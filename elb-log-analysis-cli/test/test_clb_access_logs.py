"""Tests for all CLB access log report modules."""

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from modules.clb_access_logs import (
    clb_time_range,
    clb_payload_size,
    clb_response_codes,
    clb_request_count_over_time,
    clb_backend_distribution,
    clb_top_talkers,
    clb_latency_analysis,
    clb_http_400_analysis,
    clb_http_405_analysis,
    clb_http_408_analysis,
    clb_http_502_analysis,
    clb_http_503_analysis,
    clb_http_504_analysis,
)

from elb_log_analysis import RunContext


def _make_clb_entry(timestamp="2024-03-15T14:55:00.123456Z", lb="test-clb",
                    client="192.168.1.1:12345", backend="10.0.0.1:80",
                    req_time="0.001", back_time="0.010", resp_time="0.000",
                    elb_status="200", back_status="200", received="100",
                    sent="512", method="GET", url="http://example.com:80/index.html"):
    return (
        f'{timestamp} {lb} {client} {backend} '
        f'{req_time} {back_time} {resp_time} {elb_status} {back_status} '
        f'{received} {sent} "{method} {url} HTTP/1.1" '
        f'"curl/7.68.0" - -'
    )


@pytest.fixture
def clb_multi_entry_dir(tmp_path):
    """CLB log dir with varied entries for comprehensive testing."""
    log_dir = tmp_path / "clb-access-logs_test-clb_20240315T1500Z"
    log_dir.mkdir()
    entries = [
        _make_clb_entry(elb_status="200", back_status="200"),
        _make_clb_entry(timestamp="2024-03-15T14:56:00.123456Z", client="10.1.1.1:9999"),
        _make_clb_entry(timestamp="2024-03-15T14:57:00.123456Z", elb_status="400", back_status="0", backend="-", back_time="-1"),
        _make_clb_entry(timestamp="2024-03-15T14:57:01.123456Z", elb_status="400", back_status="400"),
        _make_clb_entry(timestamp="2024-03-15T14:57:02.123456Z", elb_status="405", back_status="0", backend="-"),
        _make_clb_entry(timestamp="2024-03-15T14:57:03.123456Z", elb_status="405", back_status="405"),
        _make_clb_entry(timestamp="2024-03-15T14:57:04.123456Z", elb_status="408", back_status="0", backend="-"),
        _make_clb_entry(timestamp="2024-03-15T14:57:05.123456Z", elb_status="408", back_status="408"),
        _make_clb_entry(timestamp="2024-03-15T14:57:06.123456Z", elb_status="502", back_status="0", backend="-"),
        _make_clb_entry(timestamp="2024-03-15T14:57:07.123456Z", elb_status="502", back_status="502"),
        _make_clb_entry(timestamp="2024-03-15T14:57:08.123456Z", elb_status="503", back_status="0", backend="-"),
        _make_clb_entry(timestamp="2024-03-15T14:57:09.123456Z", elb_status="503", back_status="503"),
        _make_clb_entry(timestamp="2024-03-15T14:57:10.123456Z", elb_status="504", back_status="0", backend="-"),
        _make_clb_entry(timestamp="2024-03-15T14:57:11.123456Z", elb_status="504", back_status="504"),
        _make_clb_entry(timestamp="2024-03-15T14:58:00.123456Z", back_time="2.500", backend="10.0.0.2:80"),
    ]
    log_file = log_dir / "test_log.log"
    with open(log_file, "w") as f:
        f.write("\n".join(entries) + "\n")
    return str(log_dir)


class TestCLBTimeRange:
    def test_shows_timestamps(self, clb_multi_entry_dir, capsys):
        clb_time_range.run(clb_multi_entry_dir)
        out = capsys.readouterr().out
        assert "14:55:00" in out
        assert "14:58:00" in out

    def test_empty_dir(self, empty_log_dir, capsys):
        clb_time_range.run(empty_log_dir)


class TestCLBPayloadSize:
    def test_runs(self, clb_multi_entry_dir, capsys):
        clb_payload_size.run(clb_multi_entry_dir)
        out = capsys.readouterr().out
        assert len(out) > 0

    def test_empty_dir(self, empty_log_dir, capsys):
        clb_payload_size.run(empty_log_dir)


class TestCLBResponseCodes:
    def test_shows_status_codes(self, clb_multi_entry_dir, capsys):
        clb_response_codes.run(clb_multi_entry_dir)
        out = capsys.readouterr().out
        assert "200" in out

    def test_empty_dir(self, empty_log_dir, capsys):
        clb_response_codes.run(empty_log_dir)


class TestCLBRequestCountOverTime:
    def test_runs(self, clb_multi_entry_dir, capsys):
        clb_request_count_over_time.run(clb_multi_entry_dir)
        out = capsys.readouterr().out
        assert "14:55" in out or "14:57" in out

    def test_empty_dir(self, empty_log_dir, capsys):
        clb_request_count_over_time.run(empty_log_dir)


class TestCLBBackendDistribution:
    def test_shows_backends(self, clb_multi_entry_dir, capsys):
        clb_backend_distribution.run(clb_multi_entry_dir)
        out = capsys.readouterr().out
        assert "10.0.0.1" in out

    def test_empty_dir(self, empty_log_dir, capsys):
        clb_backend_distribution.run(empty_log_dir)


class TestCLBTopTalkers:
    def test_shows_client_ips(self, clb_multi_entry_dir, capsys):
        clb_top_talkers.run(clb_multi_entry_dir)
        out = capsys.readouterr().out
        assert "192.168.1.1" in out

    def test_empty_dir(self, empty_log_dir, capsys):
        clb_top_talkers.run(empty_log_dir)


class TestCLBLatencyAnalysis:
    def test_runs(self, clb_multi_entry_dir, capsys):
        clb_latency_analysis.run(clb_multi_entry_dir)
        out = capsys.readouterr().out
        assert len(out) > 0

    def test_empty_dir(self, empty_log_dir, capsys):
        clb_latency_analysis.run(empty_log_dir)


class TestCLBHTTPErrorModules:
    @pytest.mark.parametrize("module,code", [
        (clb_http_400_analysis, "400"),
        (clb_http_405_analysis, "405"),
        (clb_http_408_analysis, "408"),
        (clb_http_502_analysis, "502"),
        (clb_http_503_analysis, "503"),
        (clb_http_504_analysis, "504"),
    ])
    def test_runs_with_matching_errors(self, clb_multi_entry_dir, capsys, module, code):
        module.run(clb_multi_entry_dir)
        out = capsys.readouterr().out
        assert len(out) > 0

    @pytest.mark.parametrize("module", [
        clb_http_400_analysis,
        clb_http_405_analysis,
        clb_http_408_analysis,
        clb_http_502_analysis,
        clb_http_503_analysis,
        clb_http_504_analysis,
    ])
    def test_empty_dir(self, empty_log_dir, capsys, module):
        module.run(empty_log_dir)
        out = capsys.readouterr().out
        assert "No" in out or len(out) > 0




def _no_bare_2001_row(out):
    """True when no table row's first cell is a truncated bare '2001' hextet."""
    return not any(re.match(r'^\|\s*2001\s*\|', ln.strip()) for ln in out.splitlines())


class TestClbIPv6NotTruncated:
    """Regression: CLB ip:port parsing must split on the LAST colon so IPv6
    client and backend addresses keep every hextet."""

    def test_top_talkers_preserves_ipv6_client(self, tmp_path, capsys):
        log_dir = tmp_path / "clb-access-logs_test-clb_20240315T1500Z"
        log_dir.mkdir()
        entries = [
            _make_clb_entry(timestamp="2024-03-15T14:55:00.123456Z", client="2001:db8::1:443"),
            _make_clb_entry(timestamp="2024-03-15T14:55:01.123456Z", client="2001:db8::2:443"),
            _make_clb_entry(timestamp="2024-03-15T14:55:02.123456Z", client="192.168.1.1:12345"),
        ]
        (log_dir / "test_log.log").write_text("\n".join(entries) + "\n")
        clb_top_talkers.run(str(log_dir))
        out = capsys.readouterr().out
        assert "2001:db8::1" in out
        assert "2001:db8::2" in out
        # IPv4 unchanged: port stripped.
        assert "192.168.1.1" in out
        assert "192.168.1.1:12345" not in out
        assert _no_bare_2001_row(out)

    def test_backend_distribution_preserves_ipv6_and_handles_dash(self, tmp_path, capsys):
        log_dir = tmp_path / "clb-access-logs_test-clb_20240315T1500Z"
        log_dir.mkdir()
        entries = [
            _make_clb_entry(timestamp="2024-03-15T14:55:00.123456Z", backend="2001:db8::10:80"),
            _make_clb_entry(timestamp="2024-03-15T14:55:01.123456Z", backend="10.0.0.1:80"),
            # '-' backend (no backend selected) must still be skipped as before.
            _make_clb_entry(timestamp="2024-03-15T14:55:02.123456Z",
                            elb_status="503", back_status="0", backend="-"),
        ]
        (log_dir / "test_log.log").write_text("\n".join(entries) + "\n")
        clb_backend_distribution.run(str(log_dir))
        out = capsys.readouterr().out
        # IPv6 backend keeps every hextet, port stripped.
        assert "2001:db8::10" in out
        # IPv4 backend unchanged.
        assert "10.0.0.1" in out
        # '-' backend was skipped (not rendered as a backend row).
        assert not any(re.match(r'^\|\s*-\s*\|', ln.strip()) for ln in out.splitlines())
        assert _no_bare_2001_row(out)

    def test_request_count_drilldown_matches_uppercase_ipv6(self, tmp_path, capsys):
        # An uppercase IPv6 drill-down must normalise to the compressed lowercase
        # log value and match that client.
        log_dir = tmp_path / "clb-access-logs_test-clb_20240315T1500Z"
        log_dir.mkdir()
        entries = [
            _make_clb_entry(timestamp="2024-03-15T14:55:00.123456Z", client="2001:db8::1:443"),
            _make_clb_entry(timestamp="2024-03-15T14:55:01.123456Z", client="192.168.1.1:12345"),
        ]
        (log_dir / "test_log.log").write_text("\n".join(entries) + "\n")
        clb_request_count_over_time.run(
            str(log_dir), RunContext(interactive=False, drill_down="2001:DB8::1"))
        out = capsys.readouterr().out
        assert "Client 2001:db8::1" in out
        assert "No requests found for client IP" not in out
        assert _no_bare_2001_row(out)


def test_latency_drilldown_column_order(tmp_path, capsys, monkeypatch):
    """Drill-down tables list percentiles high to low, then MAX and AVG."""
    log_dir = tmp_path / "clb-access-logs_test-clb_20240315T1500Z"
    log_dir.mkdir()
    entries = [
        _make_clb_entry(timestamp="2024-03-15T14:55:00.123456Z", back_time="2.500", backend="10.0.0.1:80"),
        _make_clb_entry(timestamp="2024-03-15T14:55:01.123456Z", back_time="1.500", backend="10.0.0.2:80"),
    ]
    (log_dir / "test_log.log").write_text("\n".join(entries) + "\n")
    responses = iter(["500", ""])
    monkeypatch.setattr("builtins.input", lambda *a, **k: next(responses))
    clb_latency_analysis.run(str(log_dir))
    out = capsys.readouterr().out
    headers = [line for line in out.splitlines() if line.startswith('| Request') or line.startswith('| Backend IP')]
    assert len(headers) == 2
    for line in headers:
        cols = [c.strip() for c in line.strip('|').split('|')]
        assert cols[1:] == ['Count', 'P99', 'P80', 'P50', 'MAX', 'AVG']


class TestCLBTallyTieOrder:
    """Count ties keep first-seen order, as value_counts on the raw rows did."""

    def test_top_talkers_ties_keep_first_seen_order(self, tmp_path, capsys):
        log_dir = tmp_path / "clb-access-logs_test-clb_20240315T1500Z"
        log_dir.mkdir()
        clients = ["10.9.9.2:1", "10.9.9.1:1", "10.9.9.2:2", "10.9.9.1:2", "10.9.9.3:1"]
        (log_dir / "test.log").write_text("\n".join(_make_clb_entry(client=c) for c in clients) + "\n")
        clb_top_talkers.run(str(log_dir))
        out = capsys.readouterr().out
        assert out.index("10.9.9.2") < out.index("10.9.9.1") < out.index("10.9.9.3")
