"""Typer command-line interface for TriageNet.

Phase 2 exposes only the parser diagnostics command. ``analyze`` and ``serve``
arrive in later phases; keeping the CLI small makes each command easy to test.
"""

from collections import Counter
from pathlib import Path

import typer

from triagenet.config import get_settings
from triagenet.parser.pcap_reader import ParsedCapture, PcapReadError, parse_capture

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Prioritized network triage for SOC analysts.",
)


@app.callback()
def main() -> None:
    """Group commands under ``triagenet <command>``.

    Typer otherwise collapses a one-command app to the root; the explicit
    callback keeps the ``stats`` subcommand name stable as more commands land.
    """


@app.command()
def stats(
    pcap: Path = typer.Argument(
        ...,
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help="PCAP or PCAPNG capture to inspect.",
    ),
    max_packets: int | None = typer.Option(
        None,
        "--max-packets",
        min=1,
        help="Process at most this many packets (the safety ceiling still applies).",
    ),
) -> None:
    """Print parser diagnostics: protocols, talkers, DNS queries, HTTP hosts."""
    settings = get_settings()
    requested = settings.max_packets if max_packets is None else max_packets
    if requested > settings.max_packets:
        typer.echo(
            f"Note: packet limit capped at the {settings.max_packets:,} packet safety ceiling."
        )
    limit = min(requested, settings.max_packets)

    try:
        capture = parse_capture(pcap, max_packets=limit)
    except (PcapReadError, ValueError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    _print_capture(pcap, capture)


def _print_capture(source: Path, capture: ParsedCapture) -> None:
    """Render a compact, plain-text summary (safe for terminals and logs)."""
    stats = capture.stats
    typer.echo(f"Capture: {source.name}")
    typer.echo(
        f"Packets: {stats.packets_read:,} read, {stats.packets_analyzed:,} analysed, "
        f"{capture.malformed_packets:,} malformed, "
        f"{capture.unsupported_packets:,} unsupported"
    )
    typer.echo(f"Capture duration: {stats.duration_s:.2f}s")
    typer.echo(f"Flows: {stats.flows:,}")
    typer.echo(f"Truncated: {'yes' if stats.truncated else 'no'}")

    protocols = ", ".join(
        f"{name}={stats.protocol_counts[name]}" for name in sorted(stats.protocol_counts)
    )
    typer.echo(f"Protocols: {protocols or 'none'}")

    typer.echo("Top talkers:")
    if stats.top_talkers:
        for talker in stats.top_talkers:
            typer.echo(
                f"  {talker.ip!s:<39} {talker.packets:>7} packets  "
                f"{_format_bytes(talker.bytes):>10}"
            )
    else:
        typer.echo("  (none)")

    typer.echo("DNS queries:")
    dns_counts = Counter(
        observation.query_name for observation in capture.dns if not observation.is_response
    )
    _print_counts(dns_counts)

    typer.echo("HTTP hosts:")
    http_counts = Counter(observation.host for observation in capture.http if observation.host)
    _print_counts(http_counts)

    typer.echo("TLS SNI:")
    tls_counts = Counter(observation.sni for observation in capture.tls)
    _print_counts(tls_counts)

    for warning in capture.warnings:
        typer.echo(f"Warning: {warning}", err=True)


def _print_counts(counts: Counter[str], limit: int = 10) -> None:
    """Print the most common values, or ``(none)`` when empty."""
    if not counts:
        typer.echo("  (none)")
        return
    for value, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:limit]:
        typer.echo(f"  {value} x{count}")


def _format_bytes(value: int) -> str:
    """Render bytes as a short human-readable size."""
    size = float(value)
    for unit in ("B", "KiB", "MiB"):
        if size < 1024:
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GiB"


if __name__ == "__main__":  # pragma: no cover - manual entry point
    app()
