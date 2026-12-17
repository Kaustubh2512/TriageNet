"""Typer command-line interface for TriageNet.

``stats`` is the cheap parser diagnostic; ``analyze`` runs the full pipeline;
``serve`` starts the API and dashboard. Keeping commands in one thin module
makes the exit-code contract easy to see and test.
"""

import tempfile
from collections import Counter
from pathlib import Path

import typer
import uvicorn

from triagenet.analysis import AnalysisTimeoutError, analyze_file
from triagenet.config import Settings, get_settings
from triagenet.demo import build_demo_packets, write_pcap
from triagenet.models import Report, Verdict
from triagenet.parser.pcap_reader import ParsedCapture, PcapReadError, parse_capture
from triagenet.report import ReportFormat, render_report

# Exit codes are a shell contract: 0/1/2 map to the three verdicts so a SOC
# automation script can branch without parsing human-readable output.
_EXIT_CODES: dict[Verdict, int] = {
    Verdict.CLOSE: 0,
    Verdict.INVESTIGATE: 1,
    Verdict.ESCALATE: 2,
}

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


@app.command()
def analyze(
    pcap: Path | None = typer.Argument(
        None,
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help="PCAP or PCAPNG capture to triage (omit with --demo).",
    ),
    format: ReportFormat = typer.Option(
        ReportFormat.MARKDOWN, "--format", "-f", help="Report output format."
    ),
    output: Path | None = typer.Option(
        None, "--output", "-o", help="Write the report to a file instead of stdout."
    ),
    max_packets: int | None = typer.Option(
        None, "--max-packets", min=1, help="Process at most this many packets."
    ),
    no_enrich: bool = typer.Option(
        False, "--no-enrich", help="Skip external threat-intel lookups."
    ),
    demo: bool = typer.Option(
        False, "--demo", help="Analyse the built-in synthetic suspicious transfer."
    ),
) -> None:
    """Run detection, enrichment, scoring and reporting over one capture."""
    if (pcap is None) == (not demo):
        typer.echo("Error: provide a capture path or use --demo.", err=True)
        raise typer.Exit(code=1)

    settings = get_settings()
    if no_enrich:
        settings = settings.model_copy(update={"enrichment_enabled": False})
    limit = settings.max_packets if max_packets is None else min(max_packets, settings.max_packets)
    if max_packets is not None and max_packets > settings.max_packets:
        typer.echo(
            f"Note: packet limit capped at the {settings.max_packets:,} packet safety ceiling."
        )

    report = _analyze_source(pcap, settings, limit, demo)
    rendered = render_report(report, format)
    if output is None:
        typer.echo(rendered)
    else:
        output.write_text(rendered, encoding="utf-8")
        typer.echo(f"Report written to {output}")
    typer.echo(f"Verdict: {report.verdict.value.upper()} — {report.verdict_reason}", err=True)
    raise typer.Exit(code=_EXIT_CODES[report.verdict])


def _analyze_source(pcap: Path | None, settings: Settings, limit: int, demo: bool) -> Report:
    """Analyse either a supplied capture or the synthetic demo fixture."""
    if not demo and pcap is not None:
        try:
            return analyze_file(
                pcap,
                settings,
                filename=pcap.name,
                max_packets=limit,
            )
        except (PcapReadError, ValueError, AnalysisTimeoutError) as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=1) from exc

    with tempfile.TemporaryDirectory(prefix="triagenet-cli-demo-") as directory:
        path = write_pcap(Path(directory) / "demo.pcap", build_demo_packets())
        try:
            return analyze_file(
                path,
                settings,
                filename="synthetic-demo.pcap",
                max_packets=limit,
            )
        except (ValueError, AnalysisTimeoutError) as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=1) from exc


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Interface to bind."),
    port: int = typer.Option(8000, "--port", min=1, max=65_535, help="Port to bind."),
) -> None:
    """Start the API and dashboard with Uvicorn."""
    typer.echo(f"TriageNet dashboard: http://{host}:{port}/")
    uvicorn.run("triagenet.api.app:app", host=host, port=port)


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
