"""Tests for all ALB access log report modules."""

import gzip
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from modules.alb_access_logs import (
    alb_time_range,
    alb_payload_size,
    alb_response_codes,
    alb_request_count_over_time,
    alb_target_distribution,
    alb_top_talkers,
    alb_latency_analysis,
    alb_http_400_analysis,
    alb_http_401_analysis,
    alb_http_403_analysis,
    alb_http_405_analysis,
    alb_http_408_analysis,
    alb_http_413_analysis,
    alb_http_414_analysis,
    alb_http_460_analysis,
    alb_http_463_analysis,
    alb_http_464_analysis,
    alb_http_500_analysis,
    alb_http_501_analysis,
    alb_http_502_analysis,
    alb_http_503_analysis,
    alb_http_504_analysis,
    alb_http_505_analysis,
    alb_http_507_analysis,
    alb_http_561_analysis,
)


def _make_alb_entry(timestamp="2024-03-15T14:55:00.123456Z", client="192.168.1.1:12345",
                    target="10.0.0.1:80", req_time="0.001", tgt_time="0.010",
                    resp_time="0.000", elb_status="200", tgt_status="200",
                    sent="100", received="512", method="GET", url="http://example.com:80/index.html",
                    node="app/test-alb/abc123", rct_val="2024-03-15T14:55:00.122456Z"):
    return (
        f'http {timestamp} {node} '
        f'{client} {target} {req_time} {tgt_time} {resp_time} {elb_status} {tgt_status} '
        f'{sent} {received} "{method} {url} HTTP/1.1" '
        f'"curl/7.68.0" - - '
        f'arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg/abc123 '
        f'"Root=1-abc-def" "-" "-" 0 {rct_val} "forward" "-" "-" '
        f'"{target}" "{tgt_status}" "-" "-"'
    )


@pytest.fixture
def alb_multi_entry_dir(tmp_path):
    """ALB log dir with varied entries for comprehensive testing."""
    log_dir = tmp_path / "alb-access-logs_app.test-alb.abc123_20240315T1500Z"
    log_dir.mkdir()
    entries = [
        _make_alb_entry(elb_status="200", tgt_status="200"),
        _make_alb_entry(timestamp="2024-03-15T14:56:00.123456Z", elb_status="200", tgt_status="200", client="10.1.1.1:9999"),
        _make_alb_entry(timestamp="2024-03-15T14:57:00.123456Z", elb_status="400", tgt_status="-", target="-", tgt_time="-1", req_time="-1", resp_time="-1"),
        _make_alb_entry(timestamp="2024-03-15T14:57:01.123456Z", elb_status="400", tgt_status="400"),
        _make_alb_entry(timestamp="2024-03-15T14:57:02.123456Z", elb_status="401", tgt_status="-", target="-"),
        _make_alb_entry(timestamp="2024-03-15T14:57:03.123456Z", elb_status="403", tgt_status="-", target="-"),
        _make_alb_entry(timestamp="2024-03-15T14:57:04.123456Z", elb_status="405", tgt_status="-", target="-"),
        _make_alb_entry(timestamp="2024-03-15T14:57:05.123456Z", elb_status="408", tgt_status="-", target="-"),
        _make_alb_entry(timestamp="2024-03-15T14:57:06.123456Z", elb_status="413", tgt_status="-", target="-"),
        _make_alb_entry(timestamp="2024-03-15T14:57:07.123456Z", elb_status="414", tgt_status="-", target="-"),
        _make_alb_entry(timestamp="2024-03-15T14:57:08.123456Z", elb_status="460", tgt_status="-", target="-"),
        _make_alb_entry(timestamp="2024-03-15T14:57:09.123456Z", elb_status="463", tgt_status="-", target="-"),
        _make_alb_entry(timestamp="2024-03-15T14:57:10.123456Z", elb_status="464", tgt_status="-", target="-"),
        _make_alb_entry(timestamp="2024-03-15T14:57:11.123456Z", elb_status="500", tgt_status="-", target="-"),
        _make_alb_entry(timestamp="2024-03-15T14:57:12.123456Z", elb_status="500", tgt_status="500"),
        _make_alb_entry(timestamp="2024-03-15T14:57:13.123456Z", elb_status="501", tgt_status="-", target="-"),
        _make_alb_entry(timestamp="2024-03-15T14:57:14.123456Z", elb_status="502", tgt_status="-", target="-"),
        _make_alb_entry(timestamp="2024-03-15T14:57:15.123456Z", elb_status="502", tgt_status="502"),
        _make_alb_entry(timestamp="2024-03-15T14:57:16.123456Z", elb_status="503", tgt_status="-", target="-"),
        _make_alb_entry(timestamp="2024-03-15T14:57:17.123456Z", elb_status="503", tgt_status="503"),
        _make_alb_entry(timestamp="2024-03-15T14:57:18.123456Z", elb_status="504", tgt_status="-", target="-"),
        _make_alb_entry(timestamp="2024-03-15T14:57:19.123456Z", elb_status="504", tgt_status="504"),
        _make_alb_entry(timestamp="2024-03-15T14:57:20.123456Z", elb_status="505", tgt_status="-", target="-"),
        _make_alb_entry(timestamp="2024-03-15T14:57:21.123456Z", elb_status="507", tgt_status="-", target="-"),
        _make_alb_entry(timestamp="2024-03-15T14:57:22.123456Z", elb_status="561", tgt_status="-", target="-"),
        _make_alb_entry(timestamp="2024-03-15T14:58:00.123456Z", elb_status="200", tgt_status="200", tgt_time="2.500"),
    ]
    log_file = log_dir / "test_log.log.gz"
    with gzip.open(log_file, "wt") as f:
        f.write("\n".join(entries) + "\n")
    return str(log_dir)


class TestALBTimeRange:
    def test_shows_first_and_last(self, alb_multi_entry_dir, capsys):
        alb_time_range.run(alb_multi_entry_dir)
        out = capsys.readouterr().out
        assert "2024-03-15" in out
        assert "14:55:00" in out

    def test_empty_dir(self, empty_log_dir, capsys):
        alb_time_range.run(empty_log_dir)
        out = capsys.readouterr().out
        assert "No" in out or out.strip() == ""


class TestALBPayloadSize:
    def test_runs(self, alb_multi_entry_dir, capsys):
        alb_payload_size.run(alb_multi_entry_dir)
        out = capsys.readouterr().out
        assert len(out) > 0

    def test_empty_dir(self, empty_log_dir, capsys):
        alb_payload_size.run(empty_log_dir)


class TestALBResponseCodes:
    def test_shows_status_codes(self, alb_multi_entry_dir, capsys):
        alb_response_codes.run(alb_multi_entry_dir)
        out = capsys.readouterr().out
        assert "200" in out
        assert "400" in out

    def test_empty_dir(self, empty_log_dir, capsys):
        alb_response_codes.run(empty_log_dir)


class TestALBRequestCountOverTime:
    def test_runs(self, alb_multi_entry_dir, capsys):
        alb_request_count_over_time.run(alb_multi_entry_dir)
        out = capsys.readouterr().out
        assert "14:55" in out or "14:57" in out

    def test_empty_dir(self, empty_log_dir, capsys):
        alb_request_count_over_time.run(empty_log_dir)


class TestALBTargetDistribution:
    def test_shows_targets(self, alb_multi_entry_dir, capsys):
        alb_target_distribution.run(alb_multi_entry_dir)
        out = capsys.readouterr().out
        assert "10.0.0.1" in out

    def test_empty_dir(self, empty_log_dir, capsys):
        alb_target_distribution.run(empty_log_dir)


class TestALBTopTalkers:
    def test_shows_client_ips(self, alb_multi_entry_dir, capsys):
        alb_top_talkers.run(alb_multi_entry_dir)
        out = capsys.readouterr().out
        assert "192.168.1.1" in out

    def test_empty_dir(self, empty_log_dir, capsys):
        alb_top_talkers.run(empty_log_dir)


class TestALBLatencyAnalysis:
    def test_runs(self, alb_multi_entry_dir, capsys):
        alb_latency_analysis.run(alb_multi_entry_dir)
        out = capsys.readouterr().out
        assert len(out) > 0

    def test_empty_dir(self, empty_log_dir, capsys):
        alb_latency_analysis.run(empty_log_dir)


class TestALBHTTPErrorModules:
    """All HTTP error modules should run without crashing and show 'No X errors'
    when the specific error code is absent, or show results when present."""

    @pytest.mark.parametrize("module,code", [
        (alb_http_400_analysis, "400"),
        (alb_http_401_analysis, "401"),
        (alb_http_403_analysis, "403"),
        (alb_http_405_analysis, "405"),
        (alb_http_408_analysis, "408"),
        (alb_http_413_analysis, "413"),
        (alb_http_414_analysis, "414"),
        (alb_http_460_analysis, "460"),
        (alb_http_463_analysis, "463"),
        (alb_http_464_analysis, "464"),
        (alb_http_500_analysis, "500"),
        (alb_http_501_analysis, "501"),
        (alb_http_502_analysis, "502"),
        (alb_http_503_analysis, "503"),
        (alb_http_504_analysis, "504"),
        (alb_http_505_analysis, "505"),
        (alb_http_507_analysis, "507"),
        (alb_http_561_analysis, "561"),
    ])
    def test_runs_with_matching_errors(self, alb_multi_entry_dir, capsys, module, code):
        module.run(alb_multi_entry_dir)
        out = capsys.readouterr().out
        # Should produce output (either error data or "no errors found")
        assert len(out) > 0

    @pytest.mark.parametrize("module", [
        alb_http_400_analysis,
        alb_http_401_analysis,
        alb_http_403_analysis,
        alb_http_405_analysis,
        alb_http_408_analysis,
        alb_http_413_analysis,
        alb_http_414_analysis,
        alb_http_460_analysis,
        alb_http_463_analysis,
        alb_http_464_analysis,
        alb_http_500_analysis,
        alb_http_501_analysis,
        alb_http_502_analysis,
        alb_http_503_analysis,
        alb_http_504_analysis,
        alb_http_505_analysis,
        alb_http_507_analysis,
        alb_http_561_analysis,
    ])
    def test_empty_dir(self, empty_log_dir, capsys, module):
        module.run(empty_log_dir)
        out = capsys.readouterr().out
        assert "No" in out or len(out) > 0


def _write_alb_log(tmp_path, name, entries):
    """Write ALB access log entries to a gzip file under a session-style dir."""
    log_dir = tmp_path / name
    log_dir.mkdir()
    log_file = log_dir / "test_log.log.gz"
    with gzip.open(log_file, "wt") as f:
        f.write("\n".join(entries) + "\n")
    return str(log_dir)


class TestAlbHttp502_504TargetPort:
    """Port must be preserved in target identity, and the ALB-generated section
    must include a Top 10 target:port breakdown (counting the '-' no-target row)."""

    def _alb_generated_entries(self, code):
        # ALB-generated errors: elb_status == code, tgt_status == '-'.
        # Two targets share IP 10.0.0.5 on different ephemeral ports (ECS/EKS case),
        # plus a no-target row where the ALB selected no target ('-').
        base = "2024-03-15T14:5{}:0{}.123456Z"
        return [
            _make_alb_entry(timestamp=base.format(5, 0), elb_status=code, tgt_status="-", target="10.0.0.5:32768"),
            _make_alb_entry(timestamp=base.format(5, 1), elb_status=code, tgt_status="-", target="10.0.0.5:32768"),
            _make_alb_entry(timestamp=base.format(5, 2), elb_status=code, tgt_status="-", target="10.0.0.5:32768"),
            _make_alb_entry(timestamp=base.format(5, 3), elb_status=code, tgt_status="-", target="10.0.0.5:41000"),
            _make_alb_entry(timestamp=base.format(5, 4), elb_status=code, tgt_status="-", target="10.0.0.5:41000"),
            _make_alb_entry(timestamp=base.format(5, 5), elb_status=code, tgt_status="-", target="10.0.0.9:8080"),
            _make_alb_entry(timestamp=base.format(5, 6), elb_status=code, tgt_status="-", target="-"),
        ]

    def test_502_top_target_port_preserves_port(self, tmp_path, capsys):
        log_dir = _write_alb_log(tmp_path, "alb-access-logs_app.test-alb.abc123_20240315T1500Z",
                                 self._alb_generated_entries("502"))
        alb_http_502_analysis.run(log_dir)
        out = capsys.readouterr().out
        assert "Top 10 target:port" in out
        # Same IP, different ports must appear as separate rows (not collapsed).
        assert "10.0.0.5:32768" in out
        assert "10.0.0.5:41000" in out
        # The no-target '-' row is counted, and the title states the total (7).
        assert "7 ALB-generated 502" in out
        # The '-' (no target selected) row must be rendered as its own table row,
        # not silently dropped from the breakdown.
        assert any(ln.strip().startswith("| -") for ln in out.splitlines())

    def test_504_top_target_port_preserves_port(self, tmp_path, capsys):
        log_dir = _write_alb_log(tmp_path, "alb-access-logs_app.test-alb.abc123_20240315T1500Z",
                                 self._alb_generated_entries("504"))
        alb_http_504_analysis.run(log_dir)
        out = capsys.readouterr().out
        assert "Top 10 target:port" in out
        assert "10.0.0.5:32768" in out
        assert "10.0.0.5:41000" in out
        assert "7 ALB-generated 504" in out
        # The '-' (no target selected) row must be rendered as its own table row,
        # not silently dropped from the breakdown.
        assert any(ln.strip().startswith("| -") for ln in out.splitlines())

    def test_target_generated_section_shows_full_host_port(self, tmp_path, capsys):
        # Target-generated 502: elb_status == tgt_status == '502'.
        entries = [
            _make_alb_entry(timestamp="2024-03-15T14:55:00.123456Z", elb_status="502",
                            tgt_status="502", target="10.0.0.9:8080"),
        ]
        log_dir = _write_alb_log(tmp_path, "alb-access-logs_app.test-alb.abc123_20240315T1500Z", entries)
        alb_http_502_analysis.run(log_dir)
        out = capsys.readouterr().out
        # Label changed from 'Target IP' to 'Target:Port'.
        assert "Target:Port" in out
        # Full host:port preserved, not stripped to the bare IP.
        assert "10.0.0.9:8080" in out

    def test_top_target_port_capped_at_10(self, tmp_path, capsys):
        # 12 distinct ALB-generated targets with descending counts so head(10)
        # deterministically keeps 10.0.0.1..10.0.0.10 and drops 11 and 12.
        entries = []
        second = 0
        for i in range(1, 13):
            for _ in range(13 - i):
                ts = f"2024-03-15T14:55:{second % 60:02d}.{second:06d}Z"
                entries.append(_make_alb_entry(timestamp=ts, elb_status="502",
                                               tgt_status="-", target=f"10.0.0.{i}:8080"))
                second += 1
        log_dir = _write_alb_log(tmp_path, "alb-access-logs_app.test-alb.abc123_20240315T1500Z", entries)
        alb_http_502_analysis.run(log_dir)
        out = capsys.readouterr().out
        # Extract just the Top 10 target:port table.
        marker = "Top 10 target:port"
        section = out[out.index(marker):]
        section = section[:section.index("─" * 60)] if "─" * 60 in section[len(marker):] else section
        data_rows = [ln for ln in section.splitlines() if ln.strip().startswith("| 10.0.0.")]
        assert len(data_rows) == 10
        assert "10.0.0.1:8080" in out
        assert "10.0.0.11:8080" not in out
        assert "10.0.0.12:8080" not in out


def _elapsed_cell(out, label):
    """Return the Value cell for a given Metric row in the elapsed-time table."""
    for ln in out.splitlines():
        stripped = ln.strip()
        if not stripped.startswith("|"):
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) >= 2 and cells[0] == label:
            return cells[1]
    return None


class TestAlbHttp504ElapsedTime:
    """The ALB-generated HTTP 504 section reports request-to-error elapsed time
    (time - request_creation_time) so ~idle-timeout vs immediate-rejection 504s
    can be told apart. This section is exclusive to the 504 module."""

    def test_reports_max_and_min_delta(self, tmp_path, capsys):
        # Deltas chosen to exercise round-half-up bucketing and the 9.999s boundary:
        #   0.200s  -> bucket 0   (sub-second, immediate rejection)
        #   9.999s  -> bucket 10  (target connection timeout, boundary case)
        #   10.400s -> bucket 10  (target connection timeout)
        #   60.100s -> bucket 60
        #   60.000s -> bucket 60
        #   59.900s -> bucket 60  (most common bucket = 60, three rows)
        specs = [
            ("2024-03-15T14:55:10.200000Z", "2024-03-15T14:55:10.000000Z", "10.0.0.5:41000"),
            ("2024-03-15T14:55:19.999000Z", "2024-03-15T14:55:10.000000Z", "10.0.0.9:8080"),
            ("2024-03-15T14:55:20.400000Z", "2024-03-15T14:55:10.000000Z", "10.0.0.9:8080"),
            ("2024-03-15T14:56:00.100000Z", "2024-03-15T14:55:00.000000Z", "10.0.0.9:8080"),
            ("2024-03-15T14:56:00.000000Z", "2024-03-15T14:55:00.000000Z", "10.0.0.9:8080"),
            ("2024-03-15T14:55:59.900000Z", "2024-03-15T14:55:00.000000Z", "10.0.0.5:32768"),
        ]
        entries = [
            _make_alb_entry(timestamp=t, rct_val=r, elb_status="504", tgt_status="-", target=tp)
            for (t, r, tp) in specs
        ]
        log_dir = _write_alb_log(tmp_path, "alb-access-logs_app.test-alb.abc123_20240315T1500Z", entries)
        alb_http_504_analysis.run(log_dir)
        out = capsys.readouterr().out
        assert "Request-to-error elapsed time" in out
        # MAX then MIN, each to 3 dp (no whole-second rounding).
        assert _elapsed_cell(out, "MAX delta") == "60.100s"
        assert _elapsed_cell(out, "MIN delta") == "0.200s"
        # 6 deltas total. Sub-second (<1s): only the 0.2s row => 1/6 = 16.7%.
        assert _elapsed_cell(out, "% delta < 1s (immediate rejection)") == "16.7%"
        # 10-second bucket (9.999s and 10.4s both round-half-up to 10): 2/6 = 33.3%.
        # This asserts the 9.999s boundary case is captured (the bug we fixed).
        assert _elapsed_cell(out, "% delta ~10s (target connection timeout)") == "33.3%"
        # Bucket 60 is most common (three rows: 60.1, 60.0, 59.9) => 3/6 = 50.0%.
        assert _elapsed_cell(out, "% delta ~60s (most common)") == "50.0%"

    def test_missing_request_creation_time_is_skipped(self, tmp_path, capsys):
        # Two usable rows plus one with request_creation_time = '-' (skip path).
        entries = [
            _make_alb_entry(timestamp="2024-03-15T14:55:59.900000Z",
                            rct_val="2024-03-15T14:55:00.000000Z",
                            elb_status="504", tgt_status="-", target="10.0.0.5:32768"),
            _make_alb_entry(timestamp="2024-03-15T14:55:10.200000Z",
                            rct_val="2024-03-15T14:55:10.000000Z",
                            elb_status="504", tgt_status="-", target="10.0.0.5:41000"),
            _make_alb_entry(timestamp="2024-03-15T14:55:20.000000Z",
                            rct_val="-",
                            elb_status="504", tgt_status="-", target="10.0.0.9:8080"),
        ]
        log_dir = _write_alb_log(tmp_path, "alb-access-logs_app.test-alb.abc123_20240315T1500Z", entries)
        alb_http_504_analysis.run(log_dir)
        out = capsys.readouterr().out
        # Only the two rows with both timestamps are counted.
        assert "Request-to-error elapsed time" in out
        # The '-' row is reported as skipped, not counted, and does not crash.
        assert "1 row(s) skipped for missing/unparseable timestamps" in out

    def test_502_module_has_no_elapsed_section(self, tmp_path, capsys):
        # The elapsed-time section is exclusive to the 504 module; 502 is unchanged.
        entries = [
            _make_alb_entry(timestamp="2024-03-15T14:55:59.900000Z",
                            rct_val="2024-03-15T14:55:00.000000Z",
                            elb_status="502", tgt_status="-", target="10.0.0.5:32768"),
            _make_alb_entry(timestamp="2024-03-15T14:55:10.200000Z",
                            rct_val="2024-03-15T14:55:10.000000Z",
                            elb_status="502", tgt_status="-", target="10.0.0.5:41000"),
        ]
        log_dir = _write_alb_log(tmp_path, "alb-access-logs_app.test-alb.abc123_20240315T1500Z", entries)
        alb_http_502_analysis.run(log_dir)
        out = capsys.readouterr().out
        assert "Request-to-error elapsed time" not in out

    def test_most_common_bucket_tie_breaks_to_higher_value(self, tmp_path, capsys):
        # Two buckets equally common: two deltas ~5s and two deltas ~60s. The
        # tie must break to the HIGHER bucket (60), the more likely idle-timeout
        # cluster, reported as 50.0% (2 of 4).
        specs = [
            ("2024-03-15T14:55:05.000000Z", "2024-03-15T14:55:00.000000Z"),   # 5s
            ("2024-03-15T14:55:05.100000Z", "2024-03-15T14:55:00.000000Z"),   # 5.1s -> 5
            ("2024-03-15T14:56:00.000000Z", "2024-03-15T14:55:00.000000Z"),   # 60s
            ("2024-03-15T14:56:00.100000Z", "2024-03-15T14:55:00.000000Z"),   # 60.1s -> 60
        ]
        entries = [
            _make_alb_entry(timestamp=t, rct_val=r, elb_status="504", tgt_status="-",
                            target="10.0.0.9:8080")
            for (t, r) in specs
        ]
        log_dir = _write_alb_log(tmp_path, "alb-access-logs_app.test-alb.abc123_20240315T1500Z", entries)
        alb_http_504_analysis.run(log_dir)
        out = capsys.readouterr().out
        # Tie between bucket 5 (2 rows) and bucket 60 (2 rows) -> higher wins (60).
        assert _elapsed_cell(out, "% delta ~60s (most common)") == "50.0%"
        assert _elapsed_cell(out, "% delta ~5s (most common)") is None


class TestAlbTargetPortPreservation:
    """The remaining ALB report modules that show a target breakdown must
    preserve the full target:port (containerised targets can share one IP
    across many ephemeral ports) and label the breakdown 'Target:Port'."""

    def _shared_ip_target_generated(self, code):
        # Target-generated errors (elb_status == tgt_status == code) where two
        # targets share IP 10.0.0.5 on different ephemeral ports.
        return [
            _make_alb_entry(timestamp="2024-03-15T14:55:00.123456Z", elb_status=code,
                            tgt_status=code, target="10.0.0.5:32768"),
            _make_alb_entry(timestamp="2024-03-15T14:55:01.123456Z", elb_status=code,
                            tgt_status=code, target="10.0.0.5:41000"),
        ]

    @pytest.mark.parametrize("module,code", [
        (alb_http_400_analysis, "400"),
        (alb_http_500_analysis, "500"),
        (alb_http_503_analysis, "503"),
    ])
    def test_http_target_generated_preserves_port(self, tmp_path, capsys, module, code):
        log_dir = _write_alb_log(tmp_path, "alb-access-logs_app.test-alb.abc123_20240315T1500Z",
                                 self._shared_ip_target_generated(code))
        module.run(log_dir)
        out = capsys.readouterr().out
        # Label changed from 'Target IP' to 'Target:Port'.
        assert "Target:Port" in out
        # Same IP, different ports appear as separate rows (not collapsed to IP).
        assert "10.0.0.5:32768" in out
        assert "10.0.0.5:41000" in out

    def test_target_distribution_preserves_port(self, tmp_path, capsys):
        entries = [
            _make_alb_entry(timestamp="2024-03-15T14:55:00.123456Z", target="10.0.0.5:32768"),
            _make_alb_entry(timestamp="2024-03-15T14:55:01.123456Z", target="10.0.0.5:41000"),
        ]
        log_dir = _write_alb_log(tmp_path, "alb-access-logs_app.test-alb.abc123_20240315T1500Z", entries)
        alb_target_distribution.run(log_dir)
        out = capsys.readouterr().out
        assert "Target:Port" in out
        assert "10.0.0.5:32768" in out
        assert "10.0.0.5:41000" in out

    def test_latency_by_target_port_preserves_port(self, tmp_path, capsys, monkeypatch):
        # High target_processing_time (2.5s) so both rows exceed a 500ms threshold.
        # The per-target table lives in the interactive threshold drill-down, so
        # feed the threshold then an empty line to exit the prompt loop.
        entries = [
            _make_alb_entry(timestamp="2024-03-15T14:55:00.123456Z", tgt_time="2.500",
                            target="10.0.0.5:32768"),
            _make_alb_entry(timestamp="2024-03-15T14:55:01.123456Z", tgt_time="2.500",
                            target="10.0.0.5:41000"),
        ]
        log_dir = _write_alb_log(tmp_path, "alb-access-logs_app.test-alb.abc123_20240315T1500Z", entries)
        responses = iter(["500", ""])
        monkeypatch.setattr("builtins.input", lambda *a, **k: next(responses))
        alb_latency_analysis.run(log_dir)
        out = capsys.readouterr().out
        assert "By Target:Port" in out
        assert "10.0.0.5:32768" in out
        assert "10.0.0.5:41000" in out


import re

from elb_log_analysis import RunContext


def _no_bare_2001_row(out):
    """True when no table row's first cell is a truncated bare '2001' hextet."""
    return not any(re.match(r'^\|\s*2001\s*\|', ln.strip()) for ln in out.splitlines())


class TestAlbIPv6NotTruncated:
    """Regression: ip:port parsing must split on the LAST colon so IPv6
    client/target addresses keep every hextet. The old split(':')[0]
    truncated 2001:db8::1:443 to '2001', merging unrelated IPv6 clients."""

    def _ipv6_client_entries(self):
        # Two distinct IPv6 clients sharing the first hextet, plus an IPv4
        # client to prove the port is still stripped for IPv4.
        return [
            _make_alb_entry(timestamp="2024-03-15T14:55:00.123456Z", client="2001:db8::1:443"),
            _make_alb_entry(timestamp="2024-03-15T14:55:01.123456Z", client="2001:db8::1:443"),
            _make_alb_entry(timestamp="2024-03-15T14:55:02.123456Z", client="2001:db8::2:443"),
            _make_alb_entry(timestamp="2024-03-15T14:55:03.123456Z", client="192.168.1.1:12345"),
        ]

    def test_top_talkers_preserves_ipv6_client(self, tmp_path, capsys):
        log_dir = _write_alb_log(tmp_path, "alb-access-logs_app.test-alb.abc123_20240315T1500Z",
                                 self._ipv6_client_entries())
        alb_top_talkers.run(log_dir)
        out = capsys.readouterr().out
        # Full IPv6 address kept, port stripped (only the last colon removed).
        assert "2001:db8::1" in out
        # Two clients sharing the first hextet stay as separate rows.
        assert "2001:db8::2" in out
        # Never collapsed into a single bogus '2001' row.
        assert _no_bare_2001_row(out)

    def test_top_talkers_ipv4_port_stripped(self, tmp_path, capsys):
        log_dir = _write_alb_log(tmp_path, "alb-access-logs_app.test-alb.abc123_20240315T1500Z",
                                 self._ipv6_client_entries())
        alb_top_talkers.run(log_dir)
        out = capsys.readouterr().out
        # IPv4 unchanged: shown without its port.
        assert "192.168.1.1" in out
        assert "192.168.1.1:12345" not in out

    def test_request_count_drilldown_matches_ipv6_client(self, tmp_path, capsys):
        log_dir = _write_alb_log(tmp_path, "alb-access-logs_app.test-alb.abc123_20240315T1500Z",
                                 self._ipv6_client_entries())
        alb_request_count_over_time.run(
            log_dir, RunContext(interactive=False, drill_down="2001:db8::1"))
        out = capsys.readouterr().out
        # Drill-down renders a per-client pivot headed by the client IP.
        assert "Client 2001:db8::1" in out
        assert "No requests found for client IP" not in out
        assert _no_bare_2001_row(out)

    def test_request_count_drilldown_matches_bracketed_ipv6_with_port(self, tmp_path, capsys):
        # A realistically typed `[addr]:port` input must normalise to the
        # compressed log value and match the same IPv6 client.
        log_dir = _write_alb_log(tmp_path, "alb-access-logs_app.test-alb.abc123_20240315T1500Z",
                                 self._ipv6_client_entries())
        alb_request_count_over_time.run(
            log_dir, RunContext(interactive=False, drill_down="[2001:db8::1]:443"))
        out = capsys.readouterr().out
        assert "Client 2001:db8::1" in out
        assert "No requests found for client IP" not in out
        assert _no_bare_2001_row(out)


def test_latency_drilldown_column_order(tmp_path, capsys, monkeypatch):
    """Drill-down tables list percentiles high to low, then MAX and AVG."""
    entries = [
        _make_alb_entry(timestamp="2024-03-15T14:55:00.123456Z", tgt_time="2.500",
                        target="10.0.0.5:32768"),
        _make_alb_entry(timestamp="2024-03-15T14:55:01.123456Z", tgt_time="1.500",
                        target="10.0.0.6:32768"),
    ]
    log_dir = _write_alb_log(tmp_path, "alb-access-logs_app.test-alb.abc123_20240315T1500Z", entries)
    responses = iter(["500", ""])
    monkeypatch.setattr("builtins.input", lambda *a, **k: next(responses))
    alb_latency_analysis.run(log_dir)
    out = capsys.readouterr().out
    headers = [line for line in out.splitlines() if line.startswith('| Request') or line.startswith('| Target:Port')]
    assert len(headers) == 2
    for line in headers:
        cols = [c.strip() for c in line.strip('|').split('|')]
        assert cols[1:] == ['Count', 'P99', 'P80', 'P50', 'MAX', 'AVG']
