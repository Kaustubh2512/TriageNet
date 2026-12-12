"""Tests for bidirectional flow aggregation."""

from triagenet.models import Packet, Protocol
from triagenet.parser.flows import FlowBuilder

CLIENT = "10.0.0.5"
SERVER = "93.184.216.34"
SYN = 0x02
SYN_ACK = 0x12
ACK = 0x10
FIN = 0x01
RST = 0x04


def make_packet(**overrides: object) -> Packet:
    """Build a valid packet, overriding only what a test cares about."""
    fields: dict[str, object] = {
        "ts": 1_700_000_000.0,
        "src_ip": CLIENT,
        "dst_ip": SERVER,
        "src_port": 50_000,
        "dst_port": 443,
        "protocol": Protocol.TCP,
        "length": 60,
        "tcp_flags": 0,
    }
    fields.update(overrides)
    return Packet(**fields)


def test_both_directions_share_one_flow_and_keep_orientation() -> None:
    builder = FlowBuilder()
    builder.add(make_packet(ts=1.0, length=100, tcp_flags=ACK))
    builder.add(
        make_packet(
            ts=2.0,
            src_ip=SERVER,
            dst_ip=CLIENT,
            src_port=443,
            dst_port=50_000,
            length=300,
            tcp_flags=ACK,
        )
    )

    flows = builder.flows()

    assert len(flows) == 1
    flow = flows[0]
    assert str(flow.src_ip) == CLIENT
    assert (flow.packets_out, flow.packets_in) == (1, 1)
    assert (flow.bytes_out, flow.bytes_in) == (100, 300)
    assert (flow.start_ts, flow.last_ts) == (1.0, 2.0)


def test_handshake_completes_only_after_syn_synack_and_ack() -> None:
    builder = FlowBuilder()
    builder.add(make_packet(ts=1.0, tcp_flags=SYN))
    builder.add(
        make_packet(
            ts=1.1,
            src_ip=SERVER,
            dst_ip=CLIENT,
            src_port=443,
            dst_port=50_000,
            tcp_flags=SYN_ACK,
        )
    )

    assert builder.flows()[0].handshake_completed is False

    builder.add(make_packet(ts=1.2, tcp_flags=ACK))
    flow = builder.flows()[0]

    assert flow.handshake_completed is True
    assert flow.syn_count == 1
    assert flow.ack_count == 2


def test_tcp_flags_and_counts_are_aggregated() -> None:
    builder = FlowBuilder()
    builder.add(make_packet(ts=1.0, tcp_flags=SYN))
    builder.add(make_packet(ts=1.1, tcp_flags=SYN))
    builder.add(make_packet(ts=1.2, tcp_flags=FIN))
    builder.add(make_packet(ts=1.3, tcp_flags=RST))

    flow = builder.flows()[0]

    assert flow.syn_count == 2
    assert flow.fin_count == 1
    assert flow.rst_count == 1
    assert flow.handshake_completed is False


def test_arp_packets_do_not_become_flows() -> None:
    builder = FlowBuilder()
    builder.add(make_packet(protocol=Protocol.ARP, src_port=None, dst_port=None))

    assert builder.flows() == []


def test_portless_packets_merge_by_address() -> None:
    builder = FlowBuilder()
    builder.add(
        make_packet(
            ts=1.0,
            protocol=Protocol.ICMP,
            src_port=None,
            dst_port=None,
            tcp_flags=0,
        )
    )
    builder.add(
        make_packet(
            ts=2.0,
            src_ip=SERVER,
            dst_ip=CLIENT,
            protocol=Protocol.ICMP,
            src_port=None,
            dst_port=None,
            tcp_flags=0,
        )
    )

    flows = builder.flows()

    assert len(flows) == 1
    assert flows[0].total_packets == 2


def test_flows_are_returned_in_start_order() -> None:
    builder = FlowBuilder()
    builder.add(make_packet(ts=5.0, dst_port=443))
    builder.add(make_packet(ts=1.0, dst_port=80))

    starts = [flow.start_ts for flow in builder.flows()]

    assert starts == [1.0, 5.0]
