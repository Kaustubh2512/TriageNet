"""Bidirectional 5-tuple flow aggregation.

A flow groups every packet exchanged between the same two endpoints and ports.
The first packet's sender becomes the *initiator*, so ``bytes_out`` always means
"sent by whoever started the conversation" and ``bytes_in`` is the reply
direction. That orientation is what lets the exfiltration detector compare an
upload with its download without caring which IP is private.

Flows are held in a dictionary keyed by a canonical (order-independent) tuple.
Packets themselves are never stored, which keeps memory bounded on large caps.
"""

from dataclasses import dataclass

from triagenet.models import Flow, IPAddress, Packet, Protocol

_TCP_FIN = 0x01
_TCP_SYN = 0x02
_TCP_RST = 0x04
_TCP_ACK = 0x10

# (endpoint A ip, A port, endpoint B ip, B port, protocol)
FlowKey = tuple[str, int, str, int, str]


@dataclass
class _FlowState:
    """Mutable bookkeeping that is not part of the public Flow model."""

    flow: Flow
    initiator: tuple[IPAddress, int | None]
    saw_syn: bool = False
    saw_syn_ack: bool = False
    saw_ack: bool = False


class FlowBuilder:
    """Turn a stream of packets into bidirectional flows."""

    def __init__(self) -> None:
        self._states: dict[FlowKey, _FlowState] = {}

    def add(self, packet: Packet) -> None:
        """Fold one packet into its flow, creating the flow when necessary."""
        if packet.protocol is Protocol.ARP:
            # ARP has no ports and no 5-tuple; ARP analysis uses ArpEvent instead.
            return

        key = _flow_key(packet)
        state = self._states.get(key)
        if state is None:
            state = _new_state(packet)
            self._states[key] = state

        flow = state.flow
        flow.start_ts = min(flow.start_ts, packet.ts)
        flow.last_ts = max(flow.last_ts, packet.ts)

        from_initiator = (packet.src_ip, packet.src_port) == state.initiator
        if from_initiator:
            flow.packets_out += 1
            flow.bytes_out += packet.length
        else:
            flow.packets_in += 1
            flow.bytes_in += packet.length

        _update_tcp_state(state, packet, from_initiator)

    def flows(self) -> list[Flow]:
        """Return flows in first-seen order for deterministic reports."""
        return sorted(
            (state.flow for state in self._states.values()),
            key=lambda flow: (flow.start_ts, str(flow.src_ip), flow.src_port or 0),
        )


def _new_state(packet: Packet) -> _FlowState:
    """Create a flow oriented from the first packet's sender to its receiver."""
    flow = Flow(
        src_ip=packet.src_ip,
        dst_ip=packet.dst_ip,
        src_port=packet.src_port,
        dst_port=packet.dst_port,
        protocol=packet.protocol,
        start_ts=packet.ts,
        last_ts=packet.ts,
    )
    return _FlowState(flow=flow, initiator=(packet.src_ip, packet.src_port))


def _flow_key(packet: Packet) -> FlowKey:
    """Build an order-independent key so replies land in the same flow.

    Missing ports (ICMP, raw IP) use 0 as a sentinel; the public Flow model
    still stores ``None`` for those protocols.
    """
    first = (str(packet.src_ip), packet.src_port or 0)
    second = (str(packet.dst_ip), packet.dst_port or 0)
    left, right = (first, second) if first <= second else (second, first)
    return (left[0], left[1], right[0], right[1], packet.protocol.value)


def _update_tcp_state(state: _FlowState, packet: Packet, from_initiator: bool) -> None:
    """Track handshake flags without storing packets."""
    if packet.protocol is not Protocol.TCP:
        return

    flags = packet.tcp_flags
    is_syn = bool(flags & _TCP_SYN)
    is_ack = bool(flags & _TCP_ACK)

    if from_initiator and is_syn and not is_ack:
        state.saw_syn = True
        state.flow.syn_count += 1
    elif not from_initiator and is_syn and is_ack:
        # A SYN-ACK from the responder is the only proof the service replied.
        state.saw_syn_ack = True

    if from_initiator and is_ack and not is_syn:
        state.saw_ack = True

    if is_ack:
        state.flow.ack_count += 1
    if flags & _TCP_FIN:
        state.flow.fin_count += 1
    if flags & _TCP_RST:
        state.flow.rst_count += 1

    # All three legs are required: a half-open scan never reaches this state.
    state.flow.handshake_completed = state.saw_syn and state.saw_syn_ack and state.saw_ack
