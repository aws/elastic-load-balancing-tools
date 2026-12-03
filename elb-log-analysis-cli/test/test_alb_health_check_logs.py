"""Tests for all ALB health check log report modules."""

import gzip
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from modules.alb_health_check_logs import (
    alb_hc_time_range,
    alb_hc_failure_summary,
    alb_hc_failure_rate_over_time,
    alb_hc_latency,
)


def _make_hc_entry(check_type="http", timestamp="2024-03-15T14:55:00.123456Z",
                   latency="0.005", target="10.0.0.1:80",
                   target_group="targetgroup/tg-test/abc123",
                   status="PASS", status_code="200", reason="-"):
    return (
        f'{check_type} {timestamp} {latency} {target} '
        f'{target_group} {status} {status_code} {reason}'
    )


@pytest.fixture
def alb_hc_dir(tmp_path):
    """ALB health check log dir with varied entries."""
    log_dir = tmp_path / "alb-health-check-logs_app.test-alb.abc123_20240315T1500Z"
    log_dir.mkdir()
    entries = [
        _make_hc_entry(),
        _make_hc_entry(timestamp="2024-03-15T14:56:00.123456Z", target="10.0.0.2:80"),
        _make_hc_entry(timestamp="2024-03-15T14:57:00.123456Z", status="FAIL", status_code="500", reason="Target.ResponseCodeMismatch"),
        _make_hc_entry(timestamp="2024-03-15T14:57:01.123456Z", status="FAIL", status_code="-", reason="Target.Timeout", latency="10.000"),
        _make_hc_entry(timestamp="2024-03-15T14:57:02.123456Z", status="FAIL", status_code="-", reason="Target.FailedHealthChecks", target="10.0.0.3:80"),
        _make_hc_entry(timestamp="2024-03-15T14:58:00.123456Z", check_type="https", latency="0.012"),
    ]
    log_file = log_dir / "test_log.log.gz"
    with gzip.open(log_file, "wt") as f:
        f.write("\n".join(entries) + "\n")
    return str(log_dir)


class TestALBHCTimeRange:
    def test_shows_timestamps(self, alb_hc_dir, capsys):
        alb_hc_time_range.run(alb_hc_dir)
        out = capsys.readouterr().out
        assert "14:55:00" in out
        assert "14:58:00" in out

    def test_empty_dir(self, empty_log_dir, capsys):
        alb_hc_time_range.run(empty_log_dir)


class TestALBHCFailureSummary:
    def test_shows_failures(self, alb_hc_dir, capsys):
        alb_hc_failure_summary.run(alb_hc_dir)
        out = capsys.readouterr().out
        assert "FAIL" in out or "Timeout" in out or "ResponseCodeMismatch" in out

    def test_empty_dir(self, empty_log_dir, capsys):
        alb_hc_failure_summary.run(empty_log_dir)


class TestALBHCFailureRateOverTime:
    def test_runs(self, alb_hc_dir, capsys):
        alb_hc_failure_rate_over_time.run(alb_hc_dir)
        out = capsys.readouterr().out
        assert len(out) > 0

    def test_empty_dir(self, empty_log_dir, capsys):
        alb_hc_failure_rate_over_time.run(empty_log_dir)


class TestALBHCLatency:
    def test_runs(self, alb_hc_dir, capsys):
        alb_hc_latency.run(alb_hc_dir)
        out = capsys.readouterr().out
        assert len(out) > 0

    def test_empty_dir(self, empty_log_dir, capsys):
        alb_hc_latency.run(empty_log_dir)
