"""Tests for the non-interactive (argparse) CLI mode.

Covers argument parsing / exit codes, --list-lbs / --list-reports, source
resolution, --report all, drill-down default vs targeted, --use-cache latest,
and the EOF/no-hang regression (no module reaches input() in non-interactive
mode).
"""

import gzip
import importlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

import elb_log_analysis as elb
from elb_log_analysis import RunContext


# ---------------------------------------------------------------------------
# Log-entry builders (mirrors of the per-type test fixtures)
# ---------------------------------------------------------------------------

def _make_alb_entry(timestamp="2024-03-15T14:55:00.123456Z", client="192.168.1.1:12345",
                    target="10.0.0.1:80", req_time="0.001", tgt_time="0.010",
                    resp_time="0.000", elb_status="200", tgt_status="200",
                    sent="100", received="512", method="GET",
                    url="http://example.com:80/index.html", node="app/test-alb/abc123"):
    return (
        f'http {timestamp} {node} '
        f'{client} {target} {req_time} {tgt_time} {resp_time} {elb_status} {tgt_status} '
        f'{sent} {received} "{method} {url} HTTP/1.1" '
        f'"curl/7.68.0" - - '
        f'arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg/abc123 '
        f'"Root=1-abc-def" "-" "-" 0 2024-03-15T14:55:00.122456Z "forward" "-" "-" '
        f'"{target}" "{tgt_status}" "-" "-"'
    )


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


def _make_conn_entry(timestamp="2024-03-15T14:55:00.123456Z", client_ip="192.168.1.1",
                     client_port="12345", listener_port="443", tls_protocol="tlsv12",
                     tls_cipher="ECDHE-RSA-AES128-GCM-SHA256", handshake_latency="0.005",
                     cert_subject="-", cert_validity="-", cert_serial="-",
                     verify_status="Success", conn_trace_id="abc123", key_exchange="x25519"):
    return (
        f'{timestamp} {client_ip} {client_port} {listener_port} '
        f'{tls_protocol} {tls_cipher} {handshake_latency} '
        f'"{cert_subject}" {cert_validity} {cert_serial} '
        f'{verify_status} {conn_trace_id} {key_exchange}'
    )


def _make_hc_entry(check_type="http", timestamp="2024-03-15T14:55:00.123456Z",
                   latency="0.005", target="10.0.0.1:80",
                   target_group="targetgroup/tg-test/abc123",
                   status="PASS", status_code="200", reason="-"):
    return (
        f'{check_type} {timestamp} {latency} {target} '
        f'{target_group} {status} {status_code} {reason}'
    )


def _make_nlb_entry(timestamp="2024-03-15T14:55:00", client="192.168.1.1:12345",
                    destination="10.0.0.1:443", conn_time="300", handshake_time="5",
                    received="100", sent="200", tls_alert="-",
                    cert_arn="arn:aws:acm:us-east-1:123456789012:certificate/abc",
                    tls_cipher="ECDHE-RSA-AES128-GCM-SHA256", tls_version="tlsv12",
                    key_exchange="x25519", domain="example.com"):
    return (
        f'tls 2.0 {timestamp} net/test-nlb/abc123 '
        f'g]10.0.0.1:443 {client} {destination} '
        f'{conn_time} {handshake_time} {received} {sent} '
        f'{tls_alert} {cert_arn} - '
        f'{tls_cipher} {tls_version} {key_exchange} '
        f'{domain} - - - 2024-03-15T14:55:00'
    )


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def alb_dir(tmp_path):
    log_dir = tmp_path / "alb-access-logs_app.test-alb.abc123_20240315T1500Z"
    log_dir.mkdir()
    entries = [
        _make_alb_entry(elb_status="200", tgt_status="200"),
        _make_alb_entry(timestamp="2024-03-15T14:56:00.123456Z", client="10.1.1.1:9999"),
        _make_alb_entry(timestamp="2024-03-15T14:57:00.123456Z", elb_status="400", tgt_status="-", target="-"),
        _make_alb_entry(timestamp="2024-03-15T14:57:10.123456Z", elb_status="502", tgt_status="-", target="-"),
    ]
    with gzip.open(log_dir / "test_log.log.gz", "wt") as f:
        f.write("\n".join(entries) + "\n")
    return str(log_dir)


@pytest.fixture
def clb_dir(tmp_path):
    log_dir = tmp_path / "clb-access-logs_test-clb_20240315T1500Z"
    log_dir.mkdir()
    entries = [
        _make_clb_entry(),
        _make_clb_entry(timestamp="2024-03-15T14:57:00.123456Z", elb_status="400", back_status="0", backend="-"),
    ]
    with open(log_dir / "test_log.log", "w") as f:
        f.write("\n".join(entries) + "\n")
    return str(log_dir)


@pytest.fixture
def alb_conn_dir(tmp_path):
    log_dir = tmp_path / "alb-connection-logs_app.test-alb.abc123_20240315T1500Z"
    log_dir.mkdir()
    entries = [
        _make_conn_entry(),
        _make_conn_entry(timestamp="2024-03-15T14:57:01.123456Z",
                         verify_status="Failed:ClientCertRevoked",
                         cert_subject="CN=test.example.com,O=Test"),
    ]
    with gzip.open(log_dir / "test_log.log.gz", "wt") as f:
        f.write("\n".join(entries) + "\n")
    return str(log_dir)


@pytest.fixture
def alb_conn_multi_node_dir(tmp_path):
    """ALB connection logs across two real LB nodes.

    Node IP is recovered from the S3 filename (`..._<node-ip>_<hash>.log.gz`),
    so two distinct filenames yield two distinct nodes in the per-node pivot.
    """
    log_dir = tmp_path / "alb-connection-logs_app.test-alb.abc123_20240315T1500Z"
    log_dir.mkdir()
    for node_ip in ("172.31.0.1", "172.31.0.2"):
        entries = [
            _make_conn_entry(),
            _make_conn_entry(timestamp="2024-03-15T14:57:01.123456Z"),
        ]
        with gzip.open(log_dir / f"conn_{node_ip}_hash.log.gz", "wt") as f:
            f.write("\n".join(entries) + "\n")
    return str(log_dir)


@pytest.fixture
def alb_hc_dir(tmp_path):
    log_dir = tmp_path / "alb-health-check-logs_app.test-alb.abc123_20240315T1500Z"
    log_dir.mkdir()
    entries = [
        _make_hc_entry(),
        _make_hc_entry(timestamp="2024-03-15T14:56:00.123456Z", target="10.0.0.2:80"),
        _make_hc_entry(timestamp="2024-03-15T14:57:00.123456Z", status="FAIL",
                       status_code="500", reason="ResponseCodeMismatch"),
        _make_hc_entry(timestamp="2024-03-15T14:57:01.123456Z", status="FAIL",
                       status_code="-", reason="TimedOut", target="10.0.0.3:80"),
    ]
    with gzip.open(log_dir / "test_log.log.gz", "wt") as f:
        f.write("\n".join(entries) + "\n")
    return str(log_dir)


@pytest.fixture
def nlb_dir(tmp_path):
    log_dir = tmp_path / "nlb-access-logs_net.test-nlb.abc123_20240315T1500Z"
    log_dir.mkdir()
    entries = [
        _make_nlb_entry(),
        _make_nlb_entry(timestamp="2024-03-15T14:56:00", client="10.1.1.1:9999", destination="10.0.0.2:443"),
        _make_nlb_entry(timestamp="2024-03-15T14:57:01", tls_alert="49", handshake_time="-", conn_time="0"),
    ]
    with gzip.open(log_dir / "test_log.log.gz", "wt") as f:
        f.write("\n".join(entries) + "\n")
    return str(log_dir)


@pytest.fixture
def clb_multi_error_dir(tmp_path):
    """CLB access logs with two distinct ELB-generated error codes (400, 503)."""
    log_dir = tmp_path / "clb-access-logs_test-clb_20240315T1500Z"
    log_dir.mkdir()
    entries = [
        _make_clb_entry(),
        _make_clb_entry(timestamp="2024-03-15T14:57:00.123456Z", elb_status="400",
                        back_status="0", backend="-"),
        _make_clb_entry(timestamp="2024-03-15T14:57:05.123456Z", elb_status="503",
                        back_status="0", backend="-"),
    ]
    with open(log_dir / "test_log.log", "w") as f:
        f.write("\n".join(entries) + "\n")
    return str(log_dir)


@pytest.fixture
def clb_multi_client_dir(tmp_path):
    """CLB access logs with two distinct client IPs."""
    log_dir = tmp_path / "clb-access-logs_test-clb_20240315T1500Z"
    log_dir.mkdir()
    entries = [
        _make_clb_entry(),
        _make_clb_entry(timestamp="2024-03-15T14:56:00.123456Z", client="10.1.1.1:9999"),
    ]
    with open(log_dir / "test_log.log", "w") as f:
        f.write("\n".join(entries) + "\n")
    return str(log_dir)


@pytest.fixture
def nlb_multi_cipher_dir(tmp_path):
    """NLB access logs with two distinct TLS version/cipher combinations."""
    log_dir = tmp_path / "nlb-access-logs_net.test-nlb.abc123_20240315T1500Z"
    log_dir.mkdir()
    entries = [
        _make_nlb_entry(tls_cipher="ECDHE-RSA-AES128-GCM-SHA256", tls_version="tlsv12"),
        _make_nlb_entry(timestamp="2024-03-15T14:56:00", client="10.1.1.1:9999",
                        tls_cipher="ECDHE-RSA-AES256-GCM-SHA384", tls_version="tlsv13"),
    ]
    with gzip.open(log_dir / "test_log.log.gz", "wt") as f:
        f.write("\n".join(entries) + "\n")
    return str(log_dir)


def _run_cli(argv):
    """Run cli(argv) and return the SystemExit code (or None if it returned)."""
    try:
        elb.cli(argv)
    except SystemExit as e:
        return e.code if e.code is not None else 0
    return None


# ---------------------------------------------------------------------------
# Argument parsing / exit codes
# ---------------------------------------------------------------------------

class TestArgParsingExitCodes:
    def test_no_args_calls_interactive_main(self, monkeypatch):
        called = []
        monkeypatch.setattr(elb, "main", lambda: called.append(True))
        elb.cli([])
        assert called == [True]

    def test_missing_lb_type_exits_2(self):
        # --list-reports still requires --lb-type -> argparse error, exit 2
        assert _run_cli(["--list-reports"]) == 2

    def test_missing_lb_name_exits_2(self):
        assert _run_cli(["--region", "us-east-1", "--lb-type", "alb_access"]) == 2

    def test_download_path_missing_region_exits_2(self, monkeypatch):
        # The download path (no --use-cache) discovers and downloads, so --region
        # is required: omitting it is an argparse error (exit 2), and neither
        # discovery nor download is attempted.
        monkeypatch.setattr(elb, "discover_lbs",
                            lambda *a, **k: pytest.fail("discover must not be called"))
        monkeypatch.setattr(elb, "download_logs",
                            lambda *a, **k: pytest.fail("download must not be called"))
        code = _run_cli(["--lb-type", "alb_access", "--lb-name", "x", "--report", "1",
                         "--timestamp", "2024-03-15T14:55:00"])
        assert code == 2

    def test_list_lbs_missing_region_exits_2(self, monkeypatch):
        # --list-lbs calls discover_lbs, which needs a region: omitting --region
        # is an argparse error (exit 2) before discovery runs.
        monkeypatch.setattr(elb, "discover_lbs",
                            lambda *a, **k: pytest.fail("discover must not be called"))
        assert _run_cli(["--list-lbs", "--lb-type", "alb_access"]) == 2

    def test_unknown_lb_type_exits_1(self):
        assert _run_cli(["--lb-type", "bogus", "--list-reports"]) == 1

    def test_unknown_report_exits_1(self):
        code = _run_cli(["--region", "us-east-1", "--lb-type", "alb_access",
                         "--lb-name", "x", "--report", "999"])
        assert code == 1

    def test_invalid_source_literal_exits_2(self):
        # choices enforcement -> argparse error, exit 2
        assert _run_cli(["--region", "us-east-1", "--lb-type", "alb_access",
                         "--lb-name", "x", "--report", "1", "--source", "ftp"]) == 2

    def test_invalid_timestamp_exits_1(self, capsys, monkeypatch):
        # A malformed --timestamp is validated up-front: friendly Error, exit 1,
        # and no download/discovery is attempted (no traceback).
        monkeypatch.setattr(elb, "discover_lbs",
                            lambda *a, **k: pytest.fail("discover must not be called"))
        code = _run_cli(["--region", "us-east-1", "--lb-type", "alb_access",
                         "--lb-name", "x", "--report", "1",
                         "--timestamp", "not-a-timestamp"])
        out = capsys.readouterr().out
        assert code == 1
        assert "Error:" in out
        assert "invalid --timestamp" in out

    def test_timestamp_with_z_suffix_accepted(self, capsys, monkeypatch, alb_dir):
        # A trailing 'Z' (a common, valid UTC form) must pass the up-front gate
        # and proceed to discovery/download without an invalid-timestamp error.
        monkeypatch.setattr(elb, "discover_lbs", lambda t, r: [
            {"name": "my-alb", "log_source": "s3"},
        ])
        monkeypatch.setattr(elb, "download_logs", lambda lb, ts, pad: alb_dir)
        code = _run_cli(["--region", "us-east-1", "--lb-type", "alb_access",
                         "--lb-name", "my-alb", "--report", "1",
                         "--timestamp", "2024-03-15T14:30:00Z"])
        out = capsys.readouterr().out
        assert code == 0
        assert "invalid --timestamp" not in out

    def test_timestamp_with_offset_accepted(self, capsys, monkeypatch, alb_dir):
        # An explicit '+00:00' offset must also pass the gate and proceed.
        monkeypatch.setattr(elb, "discover_lbs", lambda t, r: [
            {"name": "my-alb", "log_source": "s3"},
        ])
        monkeypatch.setattr(elb, "download_logs", lambda lb, ts, pad: alb_dir)
        code = _run_cli(["--region", "us-east-1", "--lb-type", "alb_access",
                         "--lb-name", "my-alb", "--report", "1",
                         "--timestamp", "2024-03-15T14:30:00+00:00"])
        out = capsys.readouterr().out
        assert code == 0
        assert "invalid --timestamp" not in out

    def test_malformed_timestamp_still_exits_1(self, capsys, monkeypatch):
        # A genuinely malformed value (impossible month/day/time) is still
        # rejected up-front with the friendly error and exit 1.
        monkeypatch.setattr(elb, "discover_lbs",
                            lambda *a, **k: pytest.fail("discover must not be called"))
        code = _run_cli(["--region", "us-east-1", "--lb-type", "alb_access",
                         "--lb-name", "x", "--report", "1",
                         "--timestamp", "2024-13-99T99:99"])
        out = capsys.readouterr().out
        assert code == 1
        assert "invalid --timestamp" in out


# ---------------------------------------------------------------------------
# --list-reports / --list-lbs
# ---------------------------------------------------------------------------

class TestListing:
    def test_list_reports_shape(self, capsys):
        code = _run_cli(["--list-reports", "--lb-type", "alb_access"])
        out = capsys.readouterr().out
        assert code == 0
        # Every registry key and its TITLE should appear.
        for key, (name, mod) in elb.ALB_ACCESS_LOGS.items():
            assert key in out
            assert mod.TITLE in out

    def test_list_lbs_shape(self, capsys, monkeypatch):
        monkeypatch.setattr(elb, "discover_lbs", lambda t, r: [
            {"name": "alb-both", "log_source": "s3+cloudwatch"},
            {"name": "alb-cw", "log_source": "cloudwatch"},
            {"name": "alb-s3", "log_source": "s3"},
        ])
        code = _run_cli(["--list-lbs", "--region", "us-east-1", "--lb-type", "alb_access"])
        out = capsys.readouterr().out
        assert code == 0
        assert "alb-both" in out and "s3+cloudwatch" in out
        assert "alb-cw" in out and "cloudwatch" in out
        assert "alb-s3" in out and "s3" in out


# ---------------------------------------------------------------------------
# Source resolution
# ---------------------------------------------------------------------------

class TestSourceResolution:
    def test_omitted_both_sources_picks_s3(self, capsys, monkeypatch, alb_dir):
        monkeypatch.setattr(elb, "discover_lbs", lambda t, r: [
            {"name": "my-alb", "log_source": "s3+cloudwatch", "arn": "arn", "cw_info": {"name": "my-alb"}},
        ])
        monkeypatch.setattr(elb, "download_logs", lambda lb, ts, pad: alb_dir)
        monkeypatch.setattr(elb, "download_logs_from_cloudwatch",
                            lambda *a, **k: pytest.fail("cloudwatch download should not be called"))
        code = _run_cli(["--region", "us-east-1", "--lb-type", "alb_access",
                         "--lb-name", "my-alb", "--report", "1",
                         "--timestamp", "2024-03-15T14:55:00"])
        out = capsys.readouterr().out
        assert code == 0
        assert "Using log source: s3" in out

    def test_omitted_cloudwatch_only_picks_cloudwatch(self, capsys, monkeypatch, alb_dir):
        monkeypatch.setattr(elb, "discover_lbs", lambda t, r: [
            {"name": "my-alb", "log_source": "cloudwatch", "arn": "arn",
             "log_group_name": "lg", "output_format": "plain"},
        ])
        monkeypatch.setattr(elb, "download_logs",
                            lambda *a, **k: pytest.fail("s3 download should not be called"))
        monkeypatch.setattr(elb, "download_logs_from_cloudwatch", lambda *a, **k: alb_dir)
        code = _run_cli(["--region", "us-east-1", "--lb-type", "alb_access",
                         "--lb-name", "my-alb", "--report", "1",
                         "--timestamp", "2024-03-15T14:55:00"])
        out = capsys.readouterr().out
        assert code == 0
        assert "Using log source: cloudwatch" in out

    def test_explicit_cloudwatch_when_only_s3_errors(self, capsys, monkeypatch):
        monkeypatch.setattr(elb, "discover_lbs", lambda t, r: [
            {"name": "my-alb", "log_source": "s3", "arn": "arn"},
        ])
        monkeypatch.setattr(elb, "download_logs",
                            lambda *a, **k: pytest.fail("download should not be called"))
        code = _run_cli(["--region", "us-east-1", "--lb-type", "alb_access",
                         "--lb-name", "my-alb", "--report", "1", "--source", "cloudwatch",
                         "--timestamp", "2024-03-15T14:55:00"])
        out = capsys.readouterr().out
        assert code == 1
        assert "not available" in out


# ---------------------------------------------------------------------------
# --report all (registry-driven)
# ---------------------------------------------------------------------------

class TestReportAll:
    def test_report_all_invokes_every_registered_report(self, monkeypatch, tmp_path):
        # A non-empty dummy dir is enough since report runs are stubbed.
        dummy = tmp_path / "alb-access-logs_app.x.y_20240315T1500Z"
        dummy.mkdir()
        (dummy / "f.log.gz").write_text("x")

        monkeypatch.setattr(elb, "discover_lbs", lambda t, r: [{"name": "x", "log_source": "s3"}])
        monkeypatch.setattr(elb, "download_logs", lambda lb, ts, pad: str(dummy))

        invoked = []
        for key, (name, mod) in elb.ALB_ACCESS_LOGS.items():
            monkeypatch.setattr(mod, "run",
                                lambda log_dir, run_context, _m=mod: invoked.append(_m.__name__))

        code = _run_cli(["--region", "us-east-1", "--lb-type", "alb_access",
                         "--lb-name", "x", "--report", "all",
                         "--timestamp", "2024-03-15T14:55:00"])
        assert code == 0
        assert len(invoked) == len(elb.ALB_ACCESS_LOGS)


# ---------------------------------------------------------------------------
# Drill-down: default (None -> all) vs targeted (value -> exactly one)
# ---------------------------------------------------------------------------

class TestDrillDownResponseCodes:
    def _patch_recorders(self, monkeypatch):
        recorded = []
        for code in ("400", "502"):
            m = importlib.import_module(f"modules.alb_access_logs.alb_http_{code}_analysis")
            monkeypatch.setattr(m, "run",
                                lambda log_dir, run_context, _c=code: recorded.append(_c))
        return recorded

    def test_default_runs_all_drilldowns(self, monkeypatch, alb_dir):
        from modules.alb_access_logs import alb_response_codes
        recorded = self._patch_recorders(monkeypatch)
        alb_response_codes.run(alb_dir, RunContext(interactive=False, drill_down=None))
        assert set(recorded) == {"400", "502"}

    def test_targeted_runs_exactly_one(self, monkeypatch, alb_dir):
        from modules.alb_access_logs import alb_response_codes
        recorded = self._patch_recorders(monkeypatch)
        alb_response_codes.run(alb_dir, RunContext(interactive=False, drill_down="400"))
        assert recorded == ["400"]


class TestDrillDownRequestCount:
    def test_default_skips_client_breakdown(self, capsys, alb_dir):
        from modules.alb_access_logs import alb_request_count_over_time
        alb_request_count_over_time.run(alb_dir, RunContext(interactive=False, drill_down=None))
        out = capsys.readouterr().out
        assert "Per-client breakdown skipped" in out
        assert "Client 192.168.1.1" not in out
        assert "Client 10.1.1.1" not in out

    def test_targeted_runs_one_client(self, capsys, alb_dir):
        from modules.alb_access_logs import alb_request_count_over_time
        alb_request_count_over_time.run(alb_dir, RunContext(interactive=False, drill_down="192.168.1.1"))
        out = capsys.readouterr().out
        assert "Client 192.168.1.1" in out
        assert "Client 10.1.1.1" not in out
        assert "Per-client breakdown skipped" not in out


class TestDrillDownHealthCheckFailureRate:
    def test_default_runs_all_targets(self, capsys, alb_hc_dir):
        from modules.alb_health_check_logs import alb_hc_failure_rate_over_time
        alb_hc_failure_rate_over_time.run(alb_hc_dir, RunContext(interactive=False, drill_down=None))
        out = capsys.readouterr().out
        assert "Target: 10.0.0.1:80" in out
        assert "Target: 10.0.0.3:80" in out

    def test_targeted_runs_one_target(self, capsys, alb_hc_dir):
        from modules.alb_health_check_logs import alb_hc_failure_rate_over_time
        alb_hc_failure_rate_over_time.run(alb_hc_dir, RunContext(interactive=False, drill_down="10.0.0.1:80"))
        out = capsys.readouterr().out
        assert "Target: 10.0.0.1:80" in out
        assert "Target: 10.0.0.3:80" not in out


class TestDrillDownConnectionCount:
    def test_default_runs_full_breakdown(self, capsys, alb_conn_dir):
        from modules.alb_connection_logs import alb_conn_connection_count_over_time
        alb_conn_connection_count_over_time.run(alb_conn_dir, RunContext(interactive=False, drill_down=None))
        out = capsys.readouterr().out
        assert "Nodes:" in out

    def test_targeted_unknown_node_reports_no_match(self, capsys, alb_conn_dir):
        from modules.alb_connection_logs import alb_conn_connection_count_over_time
        alb_conn_connection_count_over_time.run(
            alb_conn_dir, RunContext(interactive=False, drill_down="198.51.100.9"))
        out = capsys.readouterr().out
        assert "No matching nodes found" in out

    def test_partial_match_warns_and_renders_valid_node(self, capsys, alb_conn_multi_node_dir):
        # A comma-separated list mixing a real node and a bogus one must warn
        # about the unknown entry while still rendering the valid node's table.
        from modules.alb_connection_logs import alb_conn_connection_count_over_time
        alb_conn_connection_count_over_time.run(
            alb_conn_multi_node_dir,
            RunContext(interactive=False, drill_down="172.31.0.1,198.51.100.9"))
        out = capsys.readouterr().out
        assert "Ignoring unknown node(s): 198.51.100.9" in out
        assert "No matching nodes found" not in out
        assert "172.31.0.1" in out

    def test_all_valid_drilldown_prints_no_ignore_line(self, capsys, alb_conn_multi_node_dir):
        # When every requested node is valid, no "Ignoring unknown" note appears.
        from modules.alb_connection_logs import alb_conn_connection_count_over_time
        alb_conn_connection_count_over_time.run(
            alb_conn_multi_node_dir,
            RunContext(interactive=False, drill_down="172.31.0.1,172.31.0.2"))
        out = capsys.readouterr().out
        assert "Ignoring unknown node(s):" not in out
        assert "172.31.0.1" in out
        assert "172.31.0.2" in out


# ---------------------------------------------------------------------------
# Twin drill-down parity: CLB/NLB modules match their ALB counterparts
# (None -> all data-derived targets, a value -> exactly one target)
# ---------------------------------------------------------------------------

class TestDrillDownClbResponseCodes:
    def _patch_recorders(self, monkeypatch):
        recorded = []
        for code in ("400", "503"):
            m = importlib.import_module(f"modules.clb_access_logs.clb_http_{code}_analysis")
            monkeypatch.setattr(m, "run",
                                lambda log_dir, run_context, _c=code: recorded.append(_c))
        return recorded

    def test_default_runs_all_drilldowns(self, monkeypatch, clb_multi_error_dir):
        from modules.clb_access_logs import clb_response_codes
        recorded = self._patch_recorders(monkeypatch)
        clb_response_codes.run(clb_multi_error_dir, RunContext(interactive=False, drill_down=None))
        assert set(recorded) == {"400", "503"}

    def test_targeted_runs_exactly_one(self, monkeypatch, clb_multi_error_dir):
        from modules.clb_access_logs import clb_response_codes
        recorded = self._patch_recorders(monkeypatch)
        clb_response_codes.run(clb_multi_error_dir, RunContext(interactive=False, drill_down="400"))
        assert recorded == ["400"]


class TestDrillDownClbRequestCount:
    def test_default_skips_client_breakdown(self, capsys, clb_multi_client_dir):
        from modules.clb_access_logs import clb_request_count_over_time
        clb_request_count_over_time.run(clb_multi_client_dir, RunContext(interactive=False, drill_down=None))
        out = capsys.readouterr().out
        assert "Per-client breakdown skipped" in out
        assert "Client 192.168.1.1" not in out
        assert "Client 10.1.1.1" not in out

    def test_targeted_runs_one_client(self, capsys, clb_multi_client_dir):
        from modules.clb_access_logs import clb_request_count_over_time
        clb_request_count_over_time.run(clb_multi_client_dir, RunContext(interactive=False, drill_down="192.168.1.1"))
        out = capsys.readouterr().out
        assert "Client 192.168.1.1" in out
        assert "Client 10.1.1.1" not in out
        assert "Per-client breakdown skipped" not in out


class TestDrillDownNlbTlsVersionCipher:
    def test_default_runs_all_combos(self, capsys, nlb_multi_cipher_dir):
        from modules.nlb_access_logs import nlb_tls_version_cipher
        nlb_tls_version_cipher.run(nlb_multi_cipher_dir, RunContext(interactive=False, drill_down=None))
        out = capsys.readouterr().out
        # One drill-down "Top 20 Clients" table per version/cipher combo.
        assert out.count("Top 20 Clients -") == 2

    def test_targeted_runs_one_combo(self, capsys, nlb_multi_cipher_dir):
        from modules.nlb_access_logs import nlb_tls_version_cipher
        nlb_tls_version_cipher.run(
            nlb_multi_cipher_dir,
            RunContext(interactive=False, drill_down="ECDHE-RSA-AES256-GCM-SHA384"))
        out = capsys.readouterr().out
        assert out.count("Top 20 Clients -") == 1
        assert "Top 20 Clients - tlsv13 / ECDHE-RSA-AES256-GCM-SHA384" in out


class TestDrillDownNlbFrontEndImbalance:
    def test_default_skips_client_breakdown(self, capsys, nlb_dir):
        from modules.nlb_access_logs import nlb_front_end_imbalance
        nlb_front_end_imbalance.run(nlb_dir, RunContext(interactive=False, drill_down=None))
        out = capsys.readouterr().out
        assert "Per-client breakdown skipped" in out
        assert "for 192.168.1.1" not in out
        assert "for 10.1.1.1" not in out

    def test_targeted_runs_one_client(self, capsys, nlb_dir):
        from modules.nlb_access_logs import nlb_front_end_imbalance
        nlb_front_end_imbalance.run(nlb_dir, RunContext(interactive=False, drill_down="192.168.1.1"))
        out = capsys.readouterr().out
        assert "for 192.168.1.1" in out
        assert "for 10.1.1.1" not in out
        assert "Per-client breakdown skipped" not in out


# ---------------------------------------------------------------------------
# --use-cache latest
# ---------------------------------------------------------------------------

class TestUseCache:
    def test_use_cache_latest_reuses_without_download(self, capsys, monkeypatch, tmp_path, alb_dir):
        cache_root = tmp_path / "cache"
        cache_root.mkdir()
        # Copy the fixture session into the cache root under the expected prefix.
        session = cache_root / "alb-access-logs_app.cached.abc_20240315T1500Z"
        session.mkdir()
        with gzip.open(session / "f.log.gz", "wt") as f:
            f.write(_make_alb_entry() + "\n")

        monkeypatch.setattr(elb, "CACHE_DIR", str(cache_root))
        monkeypatch.setattr(elb, "download_logs",
                            lambda *a, **k: pytest.fail("download must not be called with --use-cache"))
        monkeypatch.setattr(elb, "discover_lbs",
                            lambda *a, **k: pytest.fail("discover must not be called with --use-cache"))

        code = _run_cli(["--region", "us-east-1", "--lb-type", "alb_access",
                         "--lb-name", "x", "--use-cache", "latest", "--report", "1"])
        out = capsys.readouterr().out
        assert code == 0
        assert "Using cached logs" in out

    def _cache_session(self, tmp_path, monkeypatch, folder_name):
        """Create a single cached session under a patched CACHE_DIR."""
        cache_root = tmp_path / "cache"
        cache_root.mkdir()
        session = cache_root / folder_name
        session.mkdir()
        with gzip.open(session / "f.log.gz", "wt") as f:
            f.write(_make_alb_entry() + "\n")
        monkeypatch.setattr(elb, "CACHE_DIR", str(cache_root))
        monkeypatch.setattr(elb, "download_logs",
                            lambda *a, **k: pytest.fail("download must not be called with --use-cache"))
        monkeypatch.setattr(elb, "discover_lbs",
                            lambda *a, **k: pytest.fail("discover must not be called with --use-cache"))

    def test_use_cache_without_region_succeeds(self, capsys, monkeypatch, tmp_path):
        # The cache path resolves logs locally and never touches discovery or
        # download, so --region is not required: the run must succeed (exit 0)
        # and report from the cached session.
        self._cache_session(tmp_path, monkeypatch,
                            "alb-access-logs_app.my-alb.abc_20240315T1500Z")
        code = _run_cli(["--lb-type", "alb_access", "--lb-name", "my-alb",
                         "--use-cache", "latest", "--report", "1"])
        out = capsys.readouterr().out
        assert code == 0
        assert "Using cached logs" in out

    def test_use_cache_lb_name_mismatch_warns(self, capsys, monkeypatch, tmp_path):
        # Cached session identifier is 'app.cached-alb.abc'; a different --lb-name
        # is not a substring of it, so the mismatch warning must be emitted.
        self._cache_session(tmp_path, monkeypatch,
                            "alb-access-logs_app.cached-alb.abc_20240315T1500Z")
        code = _run_cli(["--region", "us-east-1", "--lb-type", "alb_access",
                         "--lb-name", "different-alb", "--use-cache", "latest", "--report", "1"])
        out = capsys.readouterr().out
        assert code == 0
        assert "does not match the cached" in out

    def test_use_cache_lb_name_match_no_warn(self, capsys, monkeypatch, tmp_path):
        # --lb-name equals the cached identifier (CLB name) -> no warning.
        self._cache_session(tmp_path, monkeypatch,
                            "clb-access-logs_web_20240315T1500Z")
        code = _run_cli(["--lb-type", "clb_access",
                         "--lb-name", "web", "--use-cache", "latest", "--report", "1"])
        out = capsys.readouterr().out
        assert code == 0
        assert "does not match the cached" not in out

    def test_use_cache_lb_name_substring_warns(self, capsys, monkeypatch, tmp_path):
        # 'web' is only a substring of the cached 'web-2' session -> warning
        # (the identifier must match exactly, as for log file selection).
        self._cache_session(tmp_path, monkeypatch,
                            "clb-access-logs_web-2_20240315T1500Z")
        code = _run_cli(["--lb-type", "clb_access",
                         "--lb-name", "web", "--use-cache", "latest", "--report", "1"])
        out = capsys.readouterr().out
        assert code == 0
        assert "does not match the cached" in out

    def test_use_cache_slash_lb_name_matches_dotted_identifier_no_warn(
            self, capsys, monkeypatch, tmp_path):
        # Realistic ALB/NLB case: --lb-name is slash-delimited
        # ('app/my-alb/abc123') while the cache folder identifier stores the same
        # name with '/' replaced by '.' ('app.my-alb.abc123'). After slash->dot
        # normalisation the name matches, so no warning must be emitted. This is
        # the case that previously fired a spurious warning on every real run.
        self._cache_session(tmp_path, monkeypatch,
                            "alb-access-logs_app.my-alb.abc123_20240315T1500Z")
        code = _run_cli(["--region", "us-east-1", "--lb-type", "alb_access",
                         "--lb-name", "app/my-alb/abc123", "--use-cache", "latest",
                         "--report", "1"])
        out = capsys.readouterr().out
        assert code == 0
        assert "does not match the cached" not in out

    def test_use_cache_slash_lb_name_genuine_mismatch_warns(
            self, capsys, monkeypatch, tmp_path):
        # A slash-delimited name that genuinely differs from the cached identifier
        # must still warn after normalisation ('app.other-alb.zzz' is not a
        # substring of 'app.my-alb.abc123').
        self._cache_session(tmp_path, monkeypatch,
                            "alb-access-logs_app.my-alb.abc123_20240315T1500Z")
        code = _run_cli(["--region", "us-east-1", "--lb-type", "alb_access",
                         "--lb-name", "app/other-alb/zzz", "--use-cache", "latest",
                         "--report", "1"])
        out = capsys.readouterr().out
        assert code == 0
        assert "does not match the cached" in out

    def test_use_cache_explicit_folder_matching_type_resolves(self, capsys, monkeypatch, tmp_path):
        # An explicitly-named folder whose detected log type matches --lb-type
        # resolves and runs the report against the cached logs.
        self._cache_session(tmp_path, monkeypatch,
                            "alb-access-logs_app.my-alb.abc_20240315T1500Z")
        code = _run_cli(["--region", "us-east-1", "--lb-type", "alb_access",
                         "--lb-name", "my-alb", "--use-cache",
                         "alb-access-logs_app.my-alb.abc_20240315T1500Z", "--report", "1"])
        out = capsys.readouterr().out
        assert code == 0
        assert "Using cached logs" in out

    def test_use_cache_explicit_folder_type_mismatch_exits_1(self, capsys, monkeypatch, tmp_path):
        # A CLB session folder passed with --lb-type alb_access must be rejected:
        # the explicit-folder branch applies the same log-type check as 'latest',
        # so the resolver returns None and the caller exits 1 with a clear error
        # rather than running ALB modules against CLB logs (parser crash / garbage).
        cache_root = tmp_path / "cache"
        cache_root.mkdir()
        clb_folder = "clb-access-logs_test-clb_20240315T1500Z"
        session = cache_root / clb_folder
        session.mkdir()
        with gzip.open(session / "f.log.gz", "wt") as f:
            f.write(_make_clb_entry() + "\n")
        monkeypatch.setattr(elb, "CACHE_DIR", str(cache_root))
        monkeypatch.setattr(elb, "download_logs",
                            lambda *a, **k: pytest.fail("download must not be called with --use-cache"))
        monkeypatch.setattr(elb, "discover_lbs",
                            lambda *a, **k: pytest.fail("discover must not be called with --use-cache"))

        code = _run_cli(["--region", "us-east-1", "--lb-type", "alb_access",
                         "--lb-name", "x", "--use-cache", clb_folder, "--report", "1"])
        out = capsys.readouterr().out
        assert code == 1
        assert "no cached session found" in out
        # The report must never have run against the mismatched logs.
        assert "Using cached logs" not in out


# ---------------------------------------------------------------------------
# EOF / no-hang regression: no module reaches input() in non-interactive mode
# ---------------------------------------------------------------------------

ALB_HTTP_CODES = ["400", "401", "403", "405", "408", "413", "414", "460", "463",
                  "464", "500", "501", "502", "503", "504", "505", "507", "561"]
CLB_HTTP_CODES = ["400", "405", "408", "502", "503", "504"]


class TestNonInteractiveNoInput:
    def test_no_module_calls_input(self, monkeypatch, alb_dir, clb_dir, alb_conn_dir,
                                   alb_hc_dir, nlb_dir):
        # Override the autouse mock_input: any input() reached is a hard failure.
        def _boom(*a, **k):
            raise AssertionError("input() reached in non-interactive mode")
        monkeypatch.setattr("builtins.input", _boom)

        ctx = RunContext(interactive=False)
        dirs = {
            "clb_access": clb_dir,
            "alb_access": alb_dir,
            "alb_connection": alb_conn_dir,
            "alb_health_check": alb_hc_dir,
            "nlb_access": nlb_dir,
        }
        # Every registered report for every log type.
        for lb_type, reports in elb.REPORTS_BY_TYPE.items():
            for key, (name, mod) in reports.items():
                mod.run(dirs[lb_type], ctx)

        # Unregistered HTTP error analysis drill-down modules too.
        for code in ALB_HTTP_CODES:
            m = importlib.import_module(f"modules.alb_access_logs.alb_http_{code}_analysis")
            m.run(alb_dir, ctx)
        for code in CLB_HTTP_CODES:
            m = importlib.import_module(f"modules.clb_access_logs.clb_http_{code}_analysis")
            m.run(clb_dir, ctx)


# ---------------------------------------------------------------------------
# Finding A: shared CloudWatch download helper is the single source of truth
# ---------------------------------------------------------------------------

class TestCloudwatchDownloadHelper:
    def test_download_via_source_delegates_to_helper(self, monkeypatch):
        # The non-interactive path must route CloudWatch downloads through the
        # shared helper rather than duplicating the field-order/formatter wiring.
        captured = {}

        def _fake_helper(cw_lb, lb_type_key, timestamp, padding, region):
            captured.update(cw_lb=cw_lb, lb_type_key=lb_type_key,
                            timestamp=timestamp, padding=padding, region=region)
            return "/tmp/cw-dir"

        monkeypatch.setattr(elb, "_download_cloudwatch_logs", _fake_helper)
        monkeypatch.setattr(elb, "download_logs",
                            lambda *a, **k: pytest.fail("s3 download must not be called"))
        lb = {"name": "my-alb", "cw_info": {"name": "my-alb", "log_group_name": "lg"}}
        out = elb._download_via_source(lb, "alb_connection", "cloudwatch",
                                       "2024-03-15T14:55:00", 15, "us-east-1")
        assert out == "/tmp/cw-dir"
        # The merged LB's CloudWatch dict (cw_info) is unwrapped before download.
        assert captured["cw_lb"] == {"name": "my-alb", "log_group_name": "lg"}
        assert captured["lb_type_key"] == "alb_connection"
        assert captured["region"] == "us-east-1"

    def test_download_via_source_s3_uses_download_logs(self, monkeypatch):
        monkeypatch.setattr(elb, "_download_cloudwatch_logs",
                            lambda *a, **k: pytest.fail("cloudwatch helper must not be called"))
        monkeypatch.setattr(elb, "download_logs", lambda lb, ts, pad: "/tmp/s3-dir")
        out = elb._download_via_source({"name": "x"}, "alb_access", "s3",
                                       "2024-03-15T14:55:00", 15, "us-east-1")
        assert out == "/tmp/s3-dir"

    @pytest.mark.parametrize("lb_type_key,expected_label", [
        ("alb_access", "alb-access-logs"),
        ("alb_connection", "alb-connection-logs"),
        ("alb_health_check", "alb-health-check-logs"),
        ("nlb_access", "nlb-access-logs"),
    ])
    def test_helper_wires_folder_label_per_type(self, monkeypatch, lb_type_key, expected_label):
        # The helper owns the per-log-type folder-label mapping (single source of
        # truth). Each type must resolve to its documented folder label.
        captured = {}

        def _fake_download(cw_lb, timestamp, padding, **kwargs):
            captured.update(kwargs)
            captured["cw_lb"] = cw_lb
            return "/tmp/cw-dir"

        monkeypatch.setattr(elb, "download_logs_from_cloudwatch", _fake_download)
        out = elb._download_cloudwatch_logs({"name": "lb"}, lb_type_key,
                                            "2024-03-15T14:55:00", 15, "us-east-1")
        assert out == "/tmp/cw-dir"
        assert captured["folder_label"] == expected_label

    def test_fetch_logs_flow_routes_cloudwatch_through_helper(self, monkeypatch, tmp_path):
        # A CloudWatch-only ALB drives fetch_logs_flow down the use_cloudwatch
        # branch, which must call the same shared helper the scripted path uses.
        session = tmp_path / "cw-session"
        session.mkdir()
        (session / "f.log.gz").write_text("x")

        inputs = iter([
            "us-east-1",            # region
            "2",                    # LB type -> ALB access (registry index 1)
            "1",                    # select LB
            "2024-03-15T14:55:00",  # timestamp
            "",                     # padding -> default 15
        ])
        monkeypatch.setattr("builtins.input", lambda *a, **k: next(inputs))
        monkeypatch.setattr(elb, "discover_lbs", lambda t, r: [
            {"name": "my-alb", "log_source": "cloudwatch", "arn": "arn",
             "log_group_name": "lg"},
        ])
        monkeypatch.setattr(elb, "run_reports", lambda *a, **k: None)
        monkeypatch.setattr(elb, "download_logs",
                            lambda *a, **k: pytest.fail("s3 download must not be called"))
        captured = {}

        def _fake_helper(cw_lb, lb_type_key, timestamp, padding, region):
            captured.update(lb_type_key=lb_type_key, padding=padding, region=region)
            return str(session)

        monkeypatch.setattr(elb, "_download_cloudwatch_logs", _fake_helper)

        elb.fetch_logs_flow()
        assert captured["lb_type_key"] == "alb_access"
        assert captured["padding"] == 15
        assert captured["region"] == "us-east-1"


# ---------------------------------------------------------------------------
# Finding B: non-interactive client-IP breakdown requires an explicit
# --drill-down; with no drill-down the per-client fan-out is skipped entirely
# ---------------------------------------------------------------------------

MANY_CLIENT_IPS = [f"10.20.{i}.1" for i in range(1, 16)]  # 15 distinct clients


@pytest.fixture
def clb_many_clients_dir(tmp_path):
    """CLB access logs with 15 distinct client IPs."""
    log_dir = tmp_path / "clb-access-logs_test-clb_20240315T1500Z"
    log_dir.mkdir()
    entries = [
        _make_clb_entry(timestamp=f"2024-03-15T14:{i:02d}:00.123456Z",
                        client=f"{ip}:12345")
        for i, ip in enumerate(MANY_CLIENT_IPS, 1)
    ]
    with open(log_dir / "test_log.log", "w") as f:
        f.write("\n".join(entries) + "\n")
    return str(log_dir)


@pytest.fixture
def alb_many_clients_dir(tmp_path):
    """ALB access logs with 15 distinct client IPs."""
    log_dir = tmp_path / "alb-access-logs_app.test-alb.abc123_20240315T1500Z"
    log_dir.mkdir()
    entries = [
        _make_alb_entry(timestamp=f"2024-03-15T14:{i:02d}:00.123456Z",
                        client=f"{ip}:12345")
        for i, ip in enumerate(MANY_CLIENT_IPS, 1)
    ]
    with gzip.open(log_dir / "test_log.log.gz", "wt") as f:
        f.write("\n".join(entries) + "\n")
    return str(log_dir)


@pytest.fixture
def nlb_many_clients_dir(tmp_path):
    """NLB access logs with 15 distinct client IPs."""
    log_dir = tmp_path / "nlb-access-logs_net.test-nlb.abc123_20240315T1500Z"
    log_dir.mkdir()
    entries = [
        _make_nlb_entry(timestamp=f"2024-03-15T14:{i:02d}:00",
                        client=f"{ip}:12345", destination="10.0.0.1:443")
        for i, ip in enumerate(MANY_CLIENT_IPS, 1)
    ]
    with gzip.open(log_dir / "test_log.log.gz", "wt") as f:
        f.write("\n".join(entries) + "\n")
    return str(log_dir)


def _distinct_client_ips_in_output(out):
    """Count how many of the many-client fixture IPs appear in the output.

    The client IPs (10.20.N.1) only ever appear in per-client drill-down output,
    so this equals the number of client tables emitted.
    """
    return sum(1 for ip in MANY_CLIENT_IPS if ip in out)


class TestRequireDrillDownClbRequestCount:
    def test_default_skips_breakdown_and_note_does_not_scale(self, capsys, clb_many_clients_dir):
        from modules.clb_access_logs import clb_request_count_over_time
        clb_request_count_over_time.run(
            clb_many_clients_dir, RunContext(interactive=False, drill_down=None))
        out = capsys.readouterr().out
        # No per-client table is emitted, regardless of how many clients exist.
        assert _distinct_client_ips_in_output(out) == 0
        # A single skip note is printed - it does not scale with client count.
        assert out.count("Per-client breakdown skipped") == 1
        assert "top 10 client IPs" not in out

    def test_explicit_drilldown_targets_one_client(self, capsys, clb_many_clients_dir):
        from modules.clb_access_logs import clb_request_count_over_time
        clb_request_count_over_time.run(
            clb_many_clients_dir, RunContext(interactive=False, drill_down="10.20.7.1"))
        out = capsys.readouterr().out
        assert _distinct_client_ips_in_output(out) == 1
        assert "10.20.7.1" in out
        assert "Per-client breakdown skipped" not in out


class TestRequireDrillDownAlbRequestCount:
    def test_default_skips_breakdown_and_note_does_not_scale(self, capsys, alb_many_clients_dir):
        from modules.alb_access_logs import alb_request_count_over_time
        alb_request_count_over_time.run(
            alb_many_clients_dir, RunContext(interactive=False, drill_down=None))
        out = capsys.readouterr().out
        assert _distinct_client_ips_in_output(out) == 0
        assert out.count("Per-client breakdown skipped") == 1
        assert "top 10 client IPs" not in out

    def test_explicit_drilldown_targets_one_client(self, capsys, alb_many_clients_dir):
        from modules.alb_access_logs import alb_request_count_over_time
        alb_request_count_over_time.run(
            alb_many_clients_dir, RunContext(interactive=False, drill_down="10.20.7.1"))
        out = capsys.readouterr().out
        assert _distinct_client_ips_in_output(out) == 1
        assert "10.20.7.1" in out
        assert "Per-client breakdown skipped" not in out


class TestRequireDrillDownNlbFrontEndImbalance:
    def test_default_skips_breakdown_and_note_does_not_scale(self, capsys, nlb_many_clients_dir):
        from modules.nlb_access_logs import nlb_front_end_imbalance
        nlb_front_end_imbalance.run(
            nlb_many_clients_dir, RunContext(interactive=False, drill_down=None))
        out = capsys.readouterr().out
        assert _distinct_client_ips_in_output(out) == 0
        assert out.count("Per-client breakdown skipped") == 1
        assert "top 10 client IPs" not in out

    def test_explicit_drilldown_targets_one_client(self, capsys, nlb_many_clients_dir):
        from modules.nlb_access_logs import nlb_front_end_imbalance
        nlb_front_end_imbalance.run(
            nlb_many_clients_dir, RunContext(interactive=False, drill_down="10.20.7.1"))
        out = capsys.readouterr().out
        assert _distinct_client_ips_in_output(out) == 1
        assert "10.20.7.1" in out
        assert "Per-client breakdown skipped" not in out


# ---------------------------------------------------------------------------
# AWS errors beyond API errors (BotoCoreError family) never show a traceback
# ---------------------------------------------------------------------------

import botocore.exceptions as _bce  # noqa: E402
from unittest.mock import MagicMock as _MagicMock, patch as _patch  # noqa: E402

import downloader as _downloader  # noqa: E402

_BOTOCORE_ERRORS = [
    (_bce.EndpointConnectionError(endpoint_url='https://elasticloadbalancing.us-east-9.amazonaws.com/'),
     'Check the region name'),
    (_bce.ProfileNotFound(profile='nope'), 'could not be found'),
    (_bce.TokenRetrievalError(provider='sso', error_msg='expired'), 'aws sso login'),
    (_bce.UnauthorizedSSOTokenError(), 'aws sso login'),
    (_bce.PartialCredentialsError(provider='env', cred_var='AWS_SECRET_ACCESS_KEY'),
     'Partial credentials'),
]
_ERROR_IDS = [type(e).__name__ for e, _ in _BOTOCORE_ERRORS]


class TestBotocoreErrors:
    @pytest.mark.parametrize('error,expected', _BOTOCORE_ERRORS, ids=_ERROR_IDS)
    def test_discovery_wraps_botocore_error(self, error, expected):
        with _patch.object(_downloader.boto3, 'client', side_effect=error):
            with pytest.raises(_downloader.AWSError) as exc:
                _downloader.list_albs_with_logging('us-east-1')
        assert expected in str(exc.value)

    @pytest.mark.parametrize('error,expected', _BOTOCORE_ERRORS, ids=_ERROR_IDS)
    def test_s3_download_wraps_botocore_error(self, error, expected, tmp_path, monkeypatch):
        monkeypatch.setattr(_downloader.tempfile, 'gettempdir', lambda: str(tmp_path))
        lb_info = {'lb_type': 'alb', 'bucket': 'b', 'prefix': '', 'log_type': 'access',
                   'arn': 'arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/x/abc'}
        s3 = _MagicMock()
        s3.get_paginator.side_effect = error
        with _patch.object(_downloader.boto3, 'client', return_value=s3):
            with pytest.raises(_downloader.AWSError) as exc:
                _downloader.download_logs(lb_info, '2024-03-15T15:00:00', padding_minutes=5)
        assert expected in str(exc.value)

    def test_cli_list_lbs_unreachable_endpoint_exits_1(self, capsys):
        error = _bce.EndpointConnectionError(
            endpoint_url='https://elasticloadbalancing.us-east-9.amazonaws.com/')
        with _patch.object(_downloader.boto3, 'client', side_effect=error):
            code = _run_cli(['--region', 'us-east-9', '--lb-type', 'alb_access', '--list-lbs'])
        out = capsys.readouterr()
        assert code == 1
        assert 'Could not reach AWS' in out.out
        assert 'Traceback' not in out.out + out.err


# ---------------------------------------------------------------------------
# --padding range validation (0..MAX_PADDING_MINUTES), both modes
# ---------------------------------------------------------------------------

class TestPaddingValidation:
    @pytest.mark.parametrize('value', ['-1', str(elb.MAX_PADDING_MINUTES + 1), '99999999999', 'abc'])
    def test_out_of_range_padding_exits_2(self, value, capsys, monkeypatch):
        # Discovery must not be reached: argparse rejects the value first.
        monkeypatch.setattr(elb, 'discover_lbs',
                            lambda *a: pytest.fail('discovery should not run'))
        code = _run_cli(['--region', 'us-east-1', '--lb-type', 'alb_access', '--lb-name', 'x',
                         '--timestamp', '2024-03-15T14:55:00', '--padding', value, '--report', '1'])
        out = capsys.readouterr()
        assert code == 2
        assert '--padding' in out.err
        assert 'Traceback' not in out.out + out.err

    @pytest.mark.parametrize('value', ['0', str(elb.MAX_PADDING_MINUTES)])
    def test_boundary_padding_accepted(self, value, monkeypatch, tmp_path):
        dummy = tmp_path / 'alb-access-logs_app.x.y_20240315T1500Z'
        dummy.mkdir()
        (dummy / 'f.log.gz').write_text('x')
        seen = []
        monkeypatch.setattr(elb, 'discover_lbs', lambda t, r: [{'name': 'x', 'log_source': 's3'}])
        monkeypatch.setattr(elb, 'download_logs',
                            lambda lb, ts, pad: seen.append(pad) or str(dummy))
        for _key, (_name, mod) in elb.ALB_ACCESS_LOGS.items():
            monkeypatch.setattr(mod, 'run', lambda log_dir, run_context: None)
        code = _run_cli(['--region', 'us-east-1', '--lb-type', 'alb_access', '--lb-name', 'x',
                         '--timestamp', '2024-03-15T14:55:00', '--padding', value, '--report', '1'])
        assert code == 0
        assert seen == [int(value)]

    def test_interactive_reprompts_on_too_large_padding(self, monkeypatch, tmp_path, capsys):
        dummy = tmp_path / 'clb-access-logs_my-clb_20240315T1500Z'
        dummy.mkdir()
        (dummy / 'f.log').write_text('x')
        clb_index = [t[1] for t in elb.LB_TYPES].index('clb_access') + 1
        answers = iter(['us-east-1', str(clb_index), '1',
                        '2024-03-15T14:55:00', str(elb.MAX_PADDING_MINUTES + 560),
                        '2024-03-15T14:55:00', '30'])
        monkeypatch.setattr('builtins.input', lambda prompt='': next(answers))
        monkeypatch.setattr(elb, 'discover_lbs', lambda t, r: [{'name': 'my-clb'}])
        seen = []
        monkeypatch.setattr(elb, 'download_logs',
                            lambda lb, ts, pad: seen.append(pad) or str(dummy))
        monkeypatch.setattr(elb, 'run_reports', lambda log_dir, reports: None)

        elb.fetch_logs_flow()

        assert seen == [30]
        assert f'Padding must be between 0 and {elb.MAX_PADDING_MINUTES} minutes' in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Response Code Analysis: scripted default drills into 4xx/5xx only
# ---------------------------------------------------------------------------

class TestResponseCodeDefaultErrorsOnly:
    CODES = ('200', '301', '404', '502')

    def _record_drilldowns(self, monkeypatch, mod):
        recorded = []
        monkeypatch.setattr(mod, '_drill_down_code',
                            lambda log_dir, code, analysis_modules, run_context: recorded.append(code))
        return recorded

    def test_alb_default_skips_2xx_and_3xx(self, monkeypatch, tmp_path):
        from modules.alb_access_logs import alb_response_codes
        log_dir = tmp_path / 'alb-access-logs_app.test-alb.abc123_20240315T1500Z'
        log_dir.mkdir()
        lines = [_make_alb_entry(timestamp=f'2024-03-15T14:5{i}:00.123456Z', elb_status=code,
                                 tgt_status=code)
                 for i, code in enumerate(self.CODES)]
        with gzip.open(log_dir / 'test_log.log.gz', 'wt') as f:
            f.write('\n'.join(lines) + '\n')
        recorded = self._record_drilldowns(monkeypatch, alb_response_codes)
        alb_response_codes.run(str(log_dir), RunContext(interactive=False, drill_down=None))
        assert recorded == ['404', '502']

    def test_clb_default_skips_2xx_and_3xx(self, monkeypatch, tmp_path):
        from modules.clb_access_logs import clb_response_codes
        log_dir = tmp_path / 'clb-access-logs_test-clb_20240315T1500Z'
        log_dir.mkdir()
        lines = [_make_clb_entry(timestamp=f'2024-03-15T14:5{i}:00.123456Z', elb_status=code,
                                 back_status=code)
                 for i, code in enumerate(self.CODES)]
        (log_dir / 'test_log.log').write_text('\n'.join(lines) + '\n')
        recorded = self._record_drilldowns(monkeypatch, clb_response_codes)
        clb_response_codes.run(str(log_dir), RunContext(interactive=False, drill_down=None))
        assert recorded == ['404', '502']

    def test_alb_named_200_still_runs(self, monkeypatch, tmp_path):
        from modules.alb_access_logs import alb_response_codes
        log_dir = tmp_path / 'alb-access-logs_app.test-alb.abc123_20240315T1500Z'
        log_dir.mkdir()
        with gzip.open(log_dir / 'test_log.log.gz', 'wt') as f:
            f.write(_make_alb_entry(elb_status='200', tgt_status='200') + '\n')
        recorded = self._record_drilldowns(monkeypatch, alb_response_codes)
        alb_response_codes.run(str(log_dir), RunContext(interactive=False, drill_down='200'))
        assert recorded == ['200']


# ---------------------------------------------------------------------------
# CLB discovery: every client (including STS) uses the chosen region
# ---------------------------------------------------------------------------

def test_clb_discovery_uses_chosen_region_for_all_clients():
    created = []

    def fake_client(service, **kwargs):
        created.append((service, kwargs.get('region_name')))
        client = _MagicMock()
        client.get_caller_identity.return_value = {'Account': '123456789012'}
        client.get_paginator.return_value.paginate.return_value = [{'LoadBalancerDescriptions': []}]
        return client

    with _patch.object(_downloader.boto3, 'client', side_effect=fake_client):
        assert _downloader.list_clbs_with_logging('eu-west-1') == []

    assert ('sts', 'eu-west-1') in created
    assert all(region == 'eu-west-1' for _service, region in created)


# ---------------------------------------------------------------------------
# ALB/NLB are named by resource path whatever the log source; CLB by name
# ---------------------------------------------------------------------------

_ALB_ARN = 'arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/my-alb/50dc6c495c0c9188'
_NLB_ARN = 'arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/net/my-nlb/c6e77e28c25b2234'


def _elbv2_client(lb_type, arn, name):
    client = _MagicMock()
    client.get_paginator.return_value.paginate.return_value = [{'LoadBalancers': [
        {'Type': lb_type, 'LoadBalancerArn': arn, 'LoadBalancerName': name},
    ]}]
    client.describe_load_balancer_attributes.return_value = {'Attributes': [
        {'Key': 'access_logs.s3.enabled', 'Value': 'true'},
        {'Key': 'access_logs.s3.bucket', 'Value': 'bucket'},
    ]}
    return client


class TestLbNames:
    def test_s3_alb_named_by_resource_path(self):
        with _patch.object(_downloader.boto3, 'client',
                           return_value=_elbv2_client('application', _ALB_ARN, 'my-alb')):
            lbs = _downloader.list_albs_with_logging('eu-west-1')
        assert [lb['name'] for lb in lbs] == ['app/my-alb/50dc6c495c0c9188']

    def test_s3_nlb_named_by_resource_path(self):
        with _patch.object(_downloader.boto3, 'client',
                           return_value=_elbv2_client('network', _NLB_ARN, 'my-nlb')):
            lbs = _downloader.list_nlbs_with_logging('eu-west-1')
        assert [lb['name'] for lb in lbs] == ['net/my-nlb/c6e77e28c25b2234']

    def test_clb_keeps_its_name(self):
        client = _MagicMock()
        client.get_caller_identity.return_value = {'Account': '123456789012'}
        client.get_paginator.return_value.paginate.return_value = [
            {'LoadBalancerDescriptions': [{'LoadBalancerName': 'my-clb'}]}]
        client.describe_load_balancer_attributes.return_value = {'LoadBalancerAttributes': {
            'AccessLog': {'Enabled': True, 'S3BucketName': 'bucket', 'S3BucketPrefix': '',
                          'EmitInterval': 5}}}
        with _patch.object(_downloader.boto3, 'client', return_value=client):
            lbs = _downloader.list_clbs_with_logging('eu-west-1')
        assert [lb['name'] for lb in lbs] == ['my-clb']

    def test_cli_selects_s3_alb_by_resource_path(self, monkeypatch, tmp_path, capsys):
        dummy = tmp_path / 'alb-access-logs_app.my-alb.50dc6c495c0c9188_20240315T1500Z_p15_s3'
        dummy.mkdir()
        (dummy / 'f.log.gz').write_text('x')
        monkeypatch.setattr(elb, 'list_albs_with_cw_logging', lambda *a, **k: [])
        selected = []
        monkeypatch.setattr(elb, 'download_logs',
                            lambda lb, ts, pad: selected.append(lb['name']) or str(dummy))
        monkeypatch.setattr(elb, '_run_report', lambda *a: True)
        with _patch.object(_downloader.boto3, 'client',
                           return_value=_elbv2_client('application', _ALB_ARN, 'my-alb')):
            code = _run_cli(['--region', 'eu-west-1', '--lb-type', 'alb_access',
                             '--lb-name', 'app/my-alb/50dc6c495c0c9188',
                             '--timestamp', '2024-03-15T15:00:00', '--report', '1'])
        assert code == 0
        assert selected == ['app/my-alb/50dc6c495c0c9188']


# ---------------------------------------------------------------------------
# --padding on its own also switches to non-interactive mode
# ---------------------------------------------------------------------------

def test_padding_alone_switches_to_noninteractive(monkeypatch, capsys):
    monkeypatch.setattr(elb, 'main', lambda: pytest.fail('interactive menu must not open'))
    # --padding alone is an incomplete scripted command -> argparse error, exit 2.
    assert _run_cli(['--padding', '30']) == 2


def test_padding_defaults_to_15_when_omitted(monkeypatch, tmp_path):
    dummy = tmp_path / 'alb-access-logs_app.x.y_20240315T1500Z_p15_s3'
    dummy.mkdir()
    (dummy / 'f.log.gz').write_text('x')
    seen = []
    monkeypatch.setattr(elb, 'discover_lbs', lambda t, r: [{'name': 'x', 'log_source': 's3'}])
    monkeypatch.setattr(elb, 'download_logs', lambda lb, ts, pad: seen.append(pad) or str(dummy))
    monkeypatch.setattr(elb, '_run_report', lambda *a: True)
    code = _run_cli(['--region', 'us-east-1', '--lb-type', 'alb_access', '--lb-name', 'x',
                     '--timestamp', '2024-03-15T14:55:00', '--report', '1'])
    assert code == 0
    assert seen == [elb.DEFAULT_PADDING_MINUTES] == [15]


# ---------------------------------------------------------------------------
# Ctrl+C and end of input exit cleanly (no traceback)
# ---------------------------------------------------------------------------

def test_ctrl_c_in_interactive_menu_exits_130(monkeypatch, capsys):
    def interrupt(prompt=''):
        raise KeyboardInterrupt
    monkeypatch.setattr('builtins.input', interrupt)
    assert _run_cli([]) == 130
    out = capsys.readouterr()
    assert 'Cancelled.' in out.out
    assert 'Traceback' not in out.out + out.err


def test_end_of_input_in_interactive_menu_exits_1(monkeypatch, capsys):
    def eof(prompt=''):
        raise EOFError
    monkeypatch.setattr('builtins.input', eof)
    assert _run_cli([]) == 1
    assert 'Input ended; exiting.' in capsys.readouterr().out


def test_ctrl_c_during_scripted_download_exits_130(monkeypatch, capsys):
    monkeypatch.setattr(elb, 'discover_lbs', lambda t, r: [{'name': 'x', 'log_source': 's3'}])

    def interrupted_download(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(elb, 'download_logs', interrupted_download)
    code = _run_cli(['--region', 'us-east-1', '--lb-type', 'alb_access', '--lb-name', 'x',
                     '--timestamp', '2024-03-15T14:55:00', '--report', '1'])
    assert code == 130
    assert 'Cancelled.' in capsys.readouterr().out


def test_end_of_input_at_a_report_pause_is_not_a_report_failure(monkeypatch, tmp_path, capsys):
    """Ctrl+D at a report's own pause ends the program; it is not reported as a failed report."""
    from modules.clb_access_logs import clb_top_talkers
    log_dir = tmp_path / 'logs'
    log_dir.mkdir()
    (log_dir / 'empty_10.0.0.1_20240315T1500Z_x.log').write_text('')

    def eof(prompt=''):
        raise EOFError
    monkeypatch.setattr('builtins.input', eof)
    with pytest.raises(EOFError):
        elb._run_report(clb_top_talkers, clb_top_talkers.TITLE, str(log_dir), RunContext(interactive=True))
    assert 'failed' not in capsys.readouterr().out
