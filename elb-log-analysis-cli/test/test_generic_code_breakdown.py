"""Tests for the generic status-code breakdown drill-down (ALB + CLB).

The generic breakdown is a fallback used from Response Code Analysis for any
status code that has no dedicated per-code module (e.g. a target-generated 404).
Dedicated modules still handle the codes they cover; these tests verify the
routing chooses correctly and that the generic module produces a breakdown for
"not catered for" codes without hanging on the non-interactive path.
"""

import gzip
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from elb_log_analysis import RunContext
from modules.alb_access_logs import alb_generic_code_breakdown, alb_response_codes
from modules.clb_access_logs import clb_generic_code_breakdown, clb_response_codes


# --- Fixtures: logs containing a target-generated 404 (no dedicated module) ---

def _alb_line(ts, elb_status, tgt_status, target="10.0.0.1:80", client="192.168.1.1:12345",
              url="http://example.com:80/missing"):
    return (
        f'http {ts} app/test-alb/abc123 {client} {target} 0.001 0.010 0.000 '
        f'{elb_status} {tgt_status} 100 512 "GET {url} HTTP/1.1" "curl/7.68.0" - - '
        f'arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg/abc123 '
        f'"Root=1-abc" "-" "-" 0 {ts} "forward" "-" "-" "{target}" "{tgt_status}" "-" "-"'
    )


@pytest.fixture
def alb_404_dir(tmp_path):
    log_dir = tmp_path / "alb-access-logs_app.test-alb.abc123_20240315T1500Z"
    log_dir.mkdir()
    entries = [
        _alb_line("2024-03-15T14:55:00.000000Z", "200", "200"),
        # target-generated 404 (no dedicated ALB module for 404)
        _alb_line("2024-03-15T14:55:01.000000Z", "404", "404", target="10.0.0.2:80"),
        _alb_line("2024-03-15T14:55:02.000000Z", "404", "404", target="10.0.0.2:80"),
        # an ALB-generated 400 (has a dedicated module)
        _alb_line("2024-03-15T14:55:03.000000Z", "400", "-", target="-"),
    ]
    (log_dir / "test.log.gz").write_bytes(gzip.compress(("\n".join(entries) + "\n").encode()))
    return str(log_dir)


def _clb_line(ts, elb_status, back_status, backend="10.0.0.1:80", client="192.168.1.1:12345",
              url="http://example.com:80/missing"):
    return (
        f'{ts} test-clb {client} {backend} 0.001 0.010 0.000 '
        f'{elb_status} {back_status} 100 512 "GET {url} HTTP/1.1" "curl/7.68.0" - -'
    )


@pytest.fixture
def clb_404_dir(tmp_path):
    log_dir = tmp_path / "clb-access-logs_test-clb_20240315T1500Z"
    log_dir.mkdir()
    entries = [
        _clb_line("2024-03-15T14:55:00.000000Z", "200", "200"),
        _clb_line("2024-03-15T14:55:01.000000Z", "404", "404", backend="10.0.0.2:80"),
        _clb_line("2024-03-15T14:55:02.000000Z", "404", "404", backend="10.0.0.2:80"),
        _clb_line("2024-03-15T14:55:03.000000Z", "400", "0", backend="-"),
    ]
    # CLB node IP is the second-to-last '_'-delimited filename token.
    (log_dir / "acc_elasticloadbalancing_eu-west-1_test-clb_20240315T1500Z_10.0.0.9_x.log").write_text(
        "\n".join(entries) + "\n")
    return str(log_dir)


# --- ALB generic breakdown ---

class TestALBGenericBreakdown:
    def test_generic_breakdown_for_404(self, alb_404_dir, capsys):
        alb_generic_code_breakdown.run(alb_404_dir, "404", RunContext(interactive=False))
        out = capsys.readouterr().out
        assert "HTTP 404 Analysis (generic breakdown)" in out
        assert "Backend target generated HTTP 404" in out
        # per-target table (the added capability) shows the backend that served 404s
        assert "Per target" in out
        assert "10.0.0.2" in out

    def test_generic_breakdown_no_entries(self, alb_404_dir, capsys):
        # A code not present -> clear message, no crash, no hang.
        alb_generic_code_breakdown.run(alb_404_dir, "418", RunContext(interactive=False))
        out = capsys.readouterr().out
        assert "No HTTP 418 responses found" in out

    def test_generic_breakdown_preserves_target_port(self, tmp_path, capsys):
        # Two target-generated 404s share IP 10.0.0.5 on different ephemeral
        # ports; the per-target:port table must keep them as separate rows and
        # label the column 'Target:Port'.
        log_dir = tmp_path / "alb-access-logs_app.test-alb.abc123_20240315T1500Z"
        log_dir.mkdir()
        entries = [
            _alb_line("2024-03-15T14:55:00.000000Z", "404", "404", target="10.0.0.5:32768"),
            _alb_line("2024-03-15T14:55:01.000000Z", "404", "404", target="10.0.0.5:41000"),
        ]
        (log_dir / "test.log.gz").write_bytes(gzip.compress(("\n".join(entries) + "\n").encode()))
        alb_generic_code_breakdown.run(str(log_dir), "404", RunContext(interactive=False))
        out = capsys.readouterr().out
        assert "Target:Port" in out
        assert "10.0.0.5:32768" in out
        assert "10.0.0.5:41000" in out

    def test_drilldown_routes_404_to_generic(self, alb_404_dir, capsys):
        # Non-interactive drill-down to 404 (no dedicated module) must produce
        # the generic breakdown, not the old "no analysis available" no-op.
        alb_response_codes.run(alb_404_dir, RunContext(interactive=False, drill_down="404"))
        out = capsys.readouterr().out
        assert "generic breakdown" in out
        assert "404" in out

    def test_drilldown_routes_400_to_dedicated(self, alb_404_dir, capsys):
        # 400 has a dedicated module -> its curated title, NOT the generic one.
        alb_response_codes.run(alb_404_dir, RunContext(interactive=False, drill_down="400"))
        out = capsys.readouterr().out
        assert "HTTP 400 Analysis" in out
        assert "400 Analysis (generic breakdown)" not in out

    def test_drilldown_all_codes_no_hang(self, alb_404_dir, capsys):
        # No drill_down -> runs every code present (dedicated + generic), no input().
        alb_response_codes.run(alb_404_dir, RunContext(interactive=False))
        out = capsys.readouterr().out
        assert "generic breakdown" in out  # 404 path
        assert "HTTP 400 Analysis" in out   # dedicated path


# --- CLB generic breakdown ---

class TestCLBGenericBreakdown:
    def test_generic_breakdown_for_404(self, clb_404_dir, capsys):
        clb_generic_code_breakdown.run(clb_404_dir, "404", RunContext(interactive=False))
        out = capsys.readouterr().out
        assert "HTTP 404 Analysis (generic breakdown)" in out
        assert "Backend generated HTTP 404" in out
        assert "Per backend" in out
        assert "10.0.0.2" in out

    def test_drilldown_routes_404_to_generic(self, clb_404_dir, capsys):
        clb_response_codes.run(clb_404_dir, RunContext(interactive=False, drill_down="404"))
        out = capsys.readouterr().out
        assert "generic breakdown" in out

    def test_drilldown_routes_400_to_dedicated(self, clb_404_dir, capsys):
        clb_response_codes.run(clb_404_dir, RunContext(interactive=False, drill_down="400"))
        out = capsys.readouterr().out
        assert "HTTP 400 Analysis" in out
        assert "400 Analysis (generic breakdown)" not in out




class TestGenericBreakdownIPv6Client:
    """The generic breakdown's top-clients table must keep full IPv6 client
    addresses (last-colon split), not truncate them to the first hextet."""

    def test_alb_generic_breakdown_preserves_ipv6_client(self, tmp_path, capsys):
        log_dir = tmp_path / "alb-access-logs_app.test-alb.abc123_20240315T1500Z"
        log_dir.mkdir()
        entries = [
            # Two target-generated 404s from IPv6 clients sharing the first hextet.
            _alb_line("2024-03-15T14:55:00.000000Z", "404", "404",
                      target="10.0.0.2:80", client="2001:db8::1:443"),
            _alb_line("2024-03-15T14:55:01.000000Z", "404", "404",
                      target="10.0.0.2:80", client="2001:db8::2:443"),
        ]
        (log_dir / "test.log.gz").write_bytes(gzip.compress(("\n".join(entries) + "\n").encode()))
        alb_generic_code_breakdown.run(str(log_dir), "404", RunContext(interactive=False))
        out = capsys.readouterr().out
        assert "Top 20 clients" in out
        assert "2001:db8::1" in out
        assert "2001:db8::2" in out
        # No collapsed bare '2001' client row.
        assert not any(re.match(r'^\|\s*2001\s*\|', ln.strip()) for ln in out.splitlines())
