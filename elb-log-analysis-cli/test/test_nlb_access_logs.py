"""Tests for all NLB access log report modules."""

import gzip
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from modules.nlb_access_logs import (
    nlb_time_range,
    nlb_front_end_imbalance,
    nlb_top_talkers,
    nlb_connection_duration,
    nlb_tls_version_cipher,
    nlb_tls_certificates,
    nlb_tls_handshake_latency,
    nlb_tls_alerts,
)

from elb_log_analysis import RunContext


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


@pytest.fixture
def nlb_dir(tmp_path):
    """NLB log dir with varied entries."""
    log_dir = tmp_path / "nlb-access-logs_net.test-nlb.abc123_20240315T1500Z"
    log_dir.mkdir()
    entries = [
        _make_nlb_entry(),
        _make_nlb_entry(timestamp="2024-03-15T14:56:00", client="10.1.1.1:9999", destination="10.0.0.2:443"),
        _make_nlb_entry(timestamp="2024-03-15T14:57:00", handshake_time="150", tls_version="tlsv13"),
        _make_nlb_entry(timestamp="2024-03-15T14:57:01", tls_alert="49", handshake_time="-", conn_time="0"),
        _make_nlb_entry(timestamp="2024-03-15T14:57:02", cert_arn="-", domain="-"),
        _make_nlb_entry(timestamp="2024-03-15T14:58:00", conn_time="86400"),
    ]
    log_file = log_dir / "test_log.log.gz"
    with gzip.open(log_file, "wt") as f:
        f.write("\n".join(entries) + "\n")
    return str(log_dir)


class TestNLBTimeRange:
    def test_shows_timestamps(self, nlb_dir, capsys):
        nlb_time_range.run(nlb_dir)
        out = capsys.readouterr().out
        assert "14:55:00" in out
        assert "14:58:00" in out

    def test_empty_dir(self, empty_log_dir, capsys):
        nlb_time_range.run(empty_log_dir)


class TestNLBFrontEndImbalance:
    def test_runs(self, nlb_dir, capsys):
        nlb_front_end_imbalance.run(nlb_dir)
        out = capsys.readouterr().out
        assert len(out) > 0

    def test_empty_dir(self, empty_log_dir, capsys):
        nlb_front_end_imbalance.run(empty_log_dir)

    def test_drilldown_matches_bracketed_ipv6_with_port(self, tmp_path, capsys):
        # A realistically typed `[addr]:port` input must normalise to the
        # compressed log value and match that IPv6 client.
        log_dir = tmp_path / "nlb-access-logs_net.test-nlb.abc123_20240315T1500Z"
        log_dir.mkdir()
        entries = [
            _make_nlb_entry(timestamp="2024-03-15T14:55:00", client="2001:db8::1:443"),
            _make_nlb_entry(timestamp="2024-03-15T14:56:00", client="192.168.1.1:12345"),
        ]
        with gzip.open(log_dir / "test_log.log.gz", "wt") as f:
            f.write("\n".join(entries) + "\n")
        nlb_front_end_imbalance.run(
            str(log_dir), RunContext(interactive=False, drill_down="[2001:db8::1]:443"))
        out = capsys.readouterr().out
        assert "for 2001:db8::1" in out
        assert "No connections found for client IP" not in out


class TestNLBTopTalkers:
    def test_shows_clients(self, nlb_dir, capsys):
        nlb_top_talkers.run(nlb_dir)
        out = capsys.readouterr().out
        assert "192.168.1.1" in out

    def test_empty_dir(self, empty_log_dir, capsys):
        nlb_top_talkers.run(empty_log_dir)


class TestNLBConnectionDuration:
    def test_runs(self, nlb_dir, capsys):
        nlb_connection_duration.run(nlb_dir)
        out = capsys.readouterr().out
        assert len(out) > 0

    def test_empty_dir(self, empty_log_dir, capsys):
        nlb_connection_duration.run(empty_log_dir)


class TestNLBTLSVersionCipher:
    def test_runs(self, nlb_dir, capsys):
        nlb_tls_version_cipher.run(nlb_dir)
        out = capsys.readouterr().out
        assert "tlsv12" in out or "ECDHE" in out

    def test_empty_dir(self, empty_log_dir, capsys):
        nlb_tls_version_cipher.run(empty_log_dir)


class TestNLBTLSCertificates:
    def test_runs(self, nlb_dir, capsys):
        nlb_tls_certificates.run(nlb_dir)
        out = capsys.readouterr().out
        assert len(out) > 0

    def test_empty_dir(self, empty_log_dir, capsys):
        nlb_tls_certificates.run(empty_log_dir)


class TestNLBTLSHandshakeLatency:
    def test_runs(self, nlb_dir, capsys):
        nlb_tls_handshake_latency.run(nlb_dir)
        out = capsys.readouterr().out
        assert len(out) > 0

    def test_empty_dir(self, empty_log_dir, capsys):
        nlb_tls_handshake_latency.run(empty_log_dir)


class TestNLBTLSAlerts:
    def test_shows_alerts(self, nlb_dir, capsys):
        nlb_tls_alerts.run(nlb_dir)
        out = capsys.readouterr().out
        assert "49" in out or "No" in out

    def test_empty_dir(self, empty_log_dir, capsys):
        nlb_tls_alerts.run(empty_log_dir)


class TestNLBTallyTieOrder:
    """Count ties keep first-seen order, as value_counts on the raw rows did."""

    def test_top_talkers_ties_keep_first_seen_order(self, tmp_path, capsys):
        log_dir = tmp_path / "nlb-access-logs_net.test-nlb.abc123_20240315T1500Z"
        log_dir.mkdir()
        clients = ["10.9.9.2:1", "10.9.9.1:1", "10.9.9.2:2", "10.9.9.1:2", "10.9.9.3:1"]
        with gzip.open(log_dir / "test_log.log.gz", "wt") as f:
            f.write("\n".join(_make_nlb_entry(client=c) for c in clients) + "\n")
        nlb_top_talkers.run(str(log_dir))
        out = capsys.readouterr().out
        assert out.index("10.9.9.2") < out.index("10.9.9.1") < out.index("10.9.9.3")
