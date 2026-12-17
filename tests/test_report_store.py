"""Tests for the short-lived, bounded in-memory report store."""

from tests.test_models import make_report
from triagenet.models import Report
from triagenet.report_store import ReportStore


def test_store_returns_a_live_report() -> None:
    store = ReportStore(ttl_s=300, max_entries=2, clock=lambda: 100.0)
    report: Report = make_report()

    report_id = store.put(report)

    assert report_id == report.id
    assert store.get(report_id) is report


def test_store_expires_reports() -> None:
    now = [100.0]
    store = ReportStore(ttl_s=30, max_entries=2, clock=lambda: now[0])
    report_id = store.put(make_report())

    now[0] = 129.0
    assert store.get(report_id) is not None

    now[0] = 131.0
    assert store.get(report_id) is None


def test_store_evicts_the_oldest_entry_when_full() -> None:
    clock = [0.0]
    store = ReportStore(ttl_s=300, max_entries=2, clock=lambda: clock[0])
    first = store.put(make_report())
    clock[0] = 1.0
    second = store.put(make_report())
    clock[0] = 2.0
    third = store.put(make_report())

    assert store.get(first) is None
    assert store.get(second) is not None
    assert store.get(third) is not None


def test_store_can_be_cleared() -> None:
    store = ReportStore(ttl_s=300, max_entries=2)
    report_id = store.put(make_report())

    store.clear()

    assert store.get(report_id) is None
