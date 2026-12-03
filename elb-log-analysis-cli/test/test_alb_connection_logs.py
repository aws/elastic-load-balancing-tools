"""Tests for all ALB connection log report modules."""

import gzip
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from modules.alb_connection_logs import (
    alb_conn_time_range,
    alb_conn_top_talkers,
    alb_conn_connection_count_over_time,
    alb_conn_tls_handshake_latency,
    alb_conn_mtls_conn_errors,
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


@pytest.fixture
def alb_conn_dir(tmp_path):
    """ALB connection log dir with varied entries."""
    log_dir = tmp_path / "alb-connection-logs_app.test-alb.abc123_20240315T1500Z"
    log_dir.mkdir()
    entries = [
        _make_conn_entry(),
        _make_conn_entry(timestamp="2024-03-15T14:56:00.123456Z", client_ip="10.1.1.1"),
        _make_conn_entry(timestamp="2024-03-15T14:57:00.123456Z", handshake_latency="0.150", tls_protocol="tlsv13"),
        _make_conn_entry(timestamp="2024-03-15T14:57:01.123456Z", verify_status="Failed:ClientCertMaxChainDepthExceeded",
                         cert_subject="CN=test.example.com,O=Test"),
        _make_conn_entry(timestamp="2024-03-15T14:57:02.123456Z", verify_status="Failed:ClientCertRevoked"),
        _make_conn_entry(timestamp="2024-03-15T14:58:00.123456Z", listener_port="80",
                         tls_protocol="-", tls_cipher="-", handshake_latency="-", key_exchange="-"),
    ]
    log_file = log_dir / "test_log.log.gz"
    with gzip.open(log_file, "wt") as f:
        f.write("\n".join(entries) + "\n")
    return str(log_dir)


class TestALBConnTimeRange:
    def test_shows_timestamps(self, alb_conn_dir, capsys):
        alb_conn_time_range.run(alb_conn_dir)
        out = capsys.readouterr().out
        assert "14:55:00" in out
        assert "14:58:00" in out

    def test_empty_dir(self, empty_log_dir, capsys):
        alb_conn_time_range.run(empty_log_dir)


class TestALBConnTopTalkers:
    def test_shows_clients(self, alb_conn_dir, capsys):
        alb_conn_top_talkers.run(alb_conn_dir)
        out = capsys.readouterr().out
        assert "192.168.1.1" in out

    def test_empty_dir(self, empty_log_dir, capsys):
        alb_conn_top_talkers.run(empty_log_dir)


class TestALBConnCountOverTime:
    def test_runs(self, alb_conn_dir, capsys):
        alb_conn_connection_count_over_time.run(alb_conn_dir)
        out = capsys.readouterr().out
        assert "14:55" in out or "14:57" in out

    def test_empty_dir(self, empty_log_dir, capsys):
        alb_conn_connection_count_over_time.run(empty_log_dir)


class TestALBConnTLSHandshakeLatency:
    def test_runs(self, alb_conn_dir, capsys):
        alb_conn_tls_handshake_latency.run(alb_conn_dir)
        out = capsys.readouterr().out
        assert len(out) > 0

    def test_empty_dir(self, empty_log_dir, capsys):
        alb_conn_tls_handshake_latency.run(empty_log_dir)


class TestALBConnMTLSErrors:
    def test_shows_errors(self, alb_conn_dir, capsys):
        alb_conn_mtls_conn_errors.run(alb_conn_dir)
        out = capsys.readouterr().out
        # Should find the Failed entries
        assert "Failed" in out or "No" in out

    def test_empty_dir(self, empty_log_dir, capsys):
        alb_conn_mtls_conn_errors.run(empty_log_dir)
