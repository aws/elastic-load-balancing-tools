"""End-to-end tests: every ALB report module against CloudWatch-delivered test data.

Each parametrized test builds fake CloudWatch JSON events, feeds them through
download_logs_from_cloudwatch with the correct format_record callback, then
invokes the module's run(log_dir) and asserts it completes without error.
"""

import json
import os
import sys
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from downloader import (
    download_logs_from_cloudwatch,
    _format_alb_access_log_record,
    _format_alb_connection_log_record,
    _format_simple_record,
    _ALB_CONNECTION_LOG_FIELD_ORDER,
    _ALB_HEALTH_CHECK_LOG_FIELD_ORDER,
)

# Import the report module dicts from the main CLI to enumerate ALL registered modules
from elb_log_analysis import ALB_ACCESS_LOGS, ALB_CONNECTION_LOGS, ALB_HEALTH_CHECK_LOGS


# --- Realistic fake CW JSON records -----------------------------------------

def _alb_access_json_records():
    """Build a set of realistic ALB access log JSON records for CW delivery."""
    base = {
        'type': 'http', 'time': '2024-03-15T14:55:00.123456Z',
        'elb': 'app/my-alb/abc123def456',
        'client_ip': '192.168.1.1', 'client_port': '12345',
        'target_ip': '10.0.0.1', 'target_port': '80',
        'request_processing_time': '0.001', 'target_processing_time': '0.010',
        'response_processing_time': '0.000', 'elb_status_code': '200',
        'target_status_code': '200', 'received_bytes': '100', 'sent_bytes': '512',
        'request_verb': 'GET', 'request_url': 'http://example.com:80/index.html',
        'request_proto': 'HTTP/1.1', 'user_agent': 'curl/7.68.0',
        'ssl_cipher': '-', 'ssl_protocol': '-',
        'target_group_arn': 'arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg-test/abc123',
        'trace_id': 'Root=1-abc-def', 'domain_name': '-', 'chosen_cert_arn': '-',
        'matched_rule_priority': '0', 'request_creation_time': '2024-03-15T14:55:00.122456Z',
        'actions_executed': 'forward', 'redirect_url': '-', 'lambda_error_reason': '-',
        'target_port_list': '10.0.0.1:80', 'target_status_code_list': '200',
        'classification': '-', 'classification_reason': '-', 'conn_trace_id': 'conn123',
    }

    records = [base.copy()]

    # Second request from different client, different timestamp
    r2 = base.copy()
    r2['time'] = '2024-03-15T14:56:00.123456Z'
    r2['request_creation_time'] = '2024-03-15T14:56:00.122456Z'
    r2['client_ip'] = '10.1.1.1'
    r2['client_port'] = '54321'
    r2['elb_status_code'] = '200'
    r2['target_status_code'] = '200'
    records.append(r2)

    # Third request with error
    r3 = base.copy()
    r3['time'] = '2024-03-15T14:57:00.123456Z'
    r3['request_creation_time'] = '2024-03-15T14:57:00.122456Z'
    r3['elb_status_code'] = '502'
    r3['target_status_code'] = '-'
    r3['target_processing_time'] = '-1'
    records.append(r3)

    # Fourth request with latency
    r4 = base.copy()
    r4['time'] = '2024-03-15T14:58:00.123456Z'
    r4['request_creation_time'] = '2024-03-15T14:58:00.122456Z'
    r4['target_processing_time'] = '5.500'
    r4['target_ip'] = '10.0.0.2'
    r4['target_port'] = '80'
    r4['target_port_list'] = '10.0.0.2:80'
    records.append(r4)

    return records


def _alb_connection_json_records():
    """Build a set of realistic ALB connection log JSON records for CW delivery."""
    base = {
        'time': '2024-03-15T14:55:00.123456Z',
        'client_ip': '192.168.1.1', 'client_port': '12345',
        'listener_port': '443', 'tls_protocol': 'tlsv12',
        'tls_cipher': 'ECDHE-RSA-AES128-GCM-SHA256',
        'tls_handshake_time': '0.005',
        'leaf_client_cert_subject': '-',
        'leaf_client_cert_validity': '-',
        'leaf_client_cert_serial_number': '-',
        'tls_verify_status': 'Success',
        'conn_trace_id': 'conn-abc123',
        'tls_keyexchange': 'x25519',
    }

    records = [base.copy()]

    # Second connection from different client
    r2 = base.copy()
    r2['time'] = '2024-03-15T14:56:00.123456Z'
    r2['client_ip'] = '10.1.1.1'
    r2['client_port'] = '54321'
    r2['tls_handshake_time'] = '0.150'
    r2['tls_protocol'] = 'tlsv13'
    r2['conn_trace_id'] = 'conn-def456'
    records.append(r2)

    # Third connection with mTLS error
    r3 = base.copy()
    r3['time'] = '2024-03-15T14:57:00.123456Z'
    r3['client_ip'] = '172.16.0.1'
    r3['client_port'] = '11111'
    r3['tls_verify_status'] = 'Failed:ClientCertMaxChainDepthExceeded'
    r3['leaf_client_cert_subject'] = 'CN=test.example.com,O=Test'
    r3['conn_trace_id'] = 'conn-ghi789'
    records.append(r3)

    # Fourth connection
    r4 = base.copy()
    r4['time'] = '2024-03-15T14:58:00.123456Z'
    r4['client_ip'] = '192.168.1.1'
    r4['client_port'] = '22222'
    r4['conn_trace_id'] = 'conn-jkl012'
    records.append(r4)

    return records


def _alb_health_check_json_records():
    """Build a set of realistic ALB health check log JSON records for CW delivery."""
    base = {
        'type': 'http',
        'time': '2024-03-15T14:55:00.123456Z',
        'target_health_check_latency': '0.005',
        'target': '10.0.0.1:80',
        'target_group': 'targetgroup/tg-test/abc123',
        'target_health_status': 'PASS',
        'target_status_code': '200',
        'target_health_reason_code': '-',
    }

    records = [base.copy()]

    # Second check passes on different target
    r2 = base.copy()
    r2['time'] = '2024-03-15T14:56:00.123456Z'
    r2['target'] = '10.0.0.2:80'
    records.append(r2)

    # Third check fails
    r3 = base.copy()
    r3['time'] = '2024-03-15T14:57:00.123456Z'
    r3['target_health_status'] = 'FAIL'
    r3['target_status_code'] = '500'
    r3['target_health_reason_code'] = 'Target.ResponseCodeMismatch'
    records.append(r3)

    # Fourth check timeout
    r4 = base.copy()
    r4['time'] = '2024-03-15T14:58:00.123456Z'
    r4['target'] = '10.0.0.3:80'
    r4['target_health_status'] = 'FAIL'
    r4['target_status_code'] = '-'
    r4['target_health_reason_code'] = 'Target.Timeout'
    r4['target_health_check_latency'] = '10.000'
    records.append(r4)

    return records


# --- Helpers for building CW-delivered log dirs ------------------------------

def _build_cw_log_dir_access(tmp_path, monkeypatch, records):
    """Build an ALB access log directory via download_logs_from_cloudwatch."""
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))

    lb_info = {
        'name': 'app/my-alb/abc123def456',
        'arn': 'arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/abc123def456',
        'lb_type': 'alb',
        'log_source': 'cloudwatch',
        'log_group_name': '/aws/vendedlogs/alb/my-alb/access',
        'output_format': 'json',
        'log_type': 'access',
    }

    events = [{'message': json.dumps(r), 'timestamp': 1710510900000 + i * 1000}
              for i, r in enumerate(records)]

    with patch('downloader.boto3.client') as mock_client:
        client = MagicMock()
        mock_client.return_value = client
        client.filter_log_events.return_value = {'events': events}

        return download_logs_from_cloudwatch(
            lb_info, '2024-03-15T14:55:00', padding_minutes=5,
            region='us-east-1', folder_label='alb-access-logs',
            format_record=_format_alb_access_log_record,
        )


def _build_cw_log_dir_connection(tmp_path, monkeypatch, records):
    """Build an ALB connection log directory via download_logs_from_cloudwatch."""
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))

    lb_info = {
        'name': 'app/my-alb/abc123def456',
        'arn': 'arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/abc123def456',
        'lb_type': 'alb',
        'log_source': 'cloudwatch',
        'log_group_name': '/aws/vendedlogs/alb/my-alb/connection',
        'output_format': 'json',
        'log_type': 'connection',
    }

    events = [{'message': json.dumps(r), 'timestamp': 1710510900000 + i * 1000}
              for i, r in enumerate(records)]

    with patch('downloader.boto3.client') as mock_client:
        client = MagicMock()
        mock_client.return_value = client
        client.filter_log_events.return_value = {'events': events}

        return download_logs_from_cloudwatch(
            lb_info, '2024-03-15T14:55:00', padding_minutes=5,
            region='us-east-1', folder_label='alb-connection-logs',
            field_order=_ALB_CONNECTION_LOG_FIELD_ORDER,
            format_record=_format_alb_connection_log_record,
        )


def _build_cw_log_dir_health_check(tmp_path, monkeypatch, records):
    """Build an ALB health check log directory via download_logs_from_cloudwatch."""
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))

    lb_info = {
        'name': 'app/my-alb/abc123def456',
        'arn': 'arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/abc123def456',
        'lb_type': 'alb',
        'log_source': 'cloudwatch',
        'log_group_name': '/aws/vendedlogs/alb/my-alb/healthcheck',
        'output_format': 'json',
        'log_type': 'health_check',
    }

    events = [{'message': json.dumps(r), 'timestamp': 1710510900000 + i * 1000}
              for i, r in enumerate(records)]

    with patch('downloader.boto3.client') as mock_client:
        client = MagicMock()
        mock_client.return_value = client
        client.filter_log_events.return_value = {'events': events}

        return download_logs_from_cloudwatch(
            lb_info, '2024-03-15T14:55:00', padding_minutes=5,
            region='us-east-1', folder_label='alb-health-check-logs',
            field_order=_ALB_HEALTH_CHECK_LOG_FIELD_ORDER,
            format_record=lambda r: _format_simple_record(r, _ALB_HEALTH_CHECK_LOG_FIELD_ORDER),
        )


# --- Parametrized E2E tests for ALB Access Log modules -----------------------

_ALB_ACCESS_MODULES = [mod for _key, (_title, mod) in ALB_ACCESS_LOGS.items()]
_ALB_ACCESS_IDS = [mod.__name__.split('.')[-1] for mod in _ALB_ACCESS_MODULES]


@pytest.mark.parametrize("module", _ALB_ACCESS_MODULES, ids=_ALB_ACCESS_IDS)
def test_alb_access_module_e2e(module, tmp_path, monkeypatch, capsys):
    """Each ALB access log module runs without error against CW-delivered data."""
    records = _alb_access_json_records()
    log_dir = _build_cw_log_dir_access(tmp_path, monkeypatch, records)

    # Verify log file was created
    files = os.listdir(log_dir)
    assert len(files) == 1
    assert files[0].endswith('.log.gz')

    # Run the module - should not raise
    module.run(log_dir)

    captured = capsys.readouterr()
    # Every module prints its TITLE somewhere in the output
    assert module.TITLE in captured.out


# --- Parametrized E2E tests for ALB Connection Log modules -------------------

_ALB_CONN_MODULES = [mod for _key, (_title, mod) in ALB_CONNECTION_LOGS.items()]
_ALB_CONN_IDS = [mod.__name__.split('.')[-1] for mod in _ALB_CONN_MODULES]


@pytest.mark.parametrize("module", _ALB_CONN_MODULES, ids=_ALB_CONN_IDS)
def test_alb_connection_module_e2e(module, tmp_path, monkeypatch, capsys):
    """Each ALB connection log module runs without error against CW-delivered data."""
    records = _alb_connection_json_records()
    log_dir = _build_cw_log_dir_connection(tmp_path, monkeypatch, records)

    # Verify log file was created
    files = os.listdir(log_dir)
    assert len(files) == 1
    assert files[0].endswith('.log.gz')

    # Run the module - should not raise
    module.run(log_dir)

    captured = capsys.readouterr()
    assert module.TITLE in captured.out


# --- Parametrized E2E tests for ALB Health Check Log modules -----------------

_ALB_HC_MODULES = [mod for _key, (_title, mod) in ALB_HEALTH_CHECK_LOGS.items()]
_ALB_HC_IDS = [mod.__name__.split('.')[-1] for mod in _ALB_HC_MODULES]


@pytest.mark.parametrize("module", _ALB_HC_MODULES, ids=_ALB_HC_IDS)
def test_alb_health_check_module_e2e(module, tmp_path, monkeypatch, capsys):
    """Each ALB health check log module runs without error against CW-delivered data."""
    records = _alb_health_check_json_records()
    log_dir = _build_cw_log_dir_health_check(tmp_path, monkeypatch, records)

    # Verify log file was created
    files = os.listdir(log_dir)
    assert len(files) == 1
    assert files[0].endswith('.log.gz')

    # Run the module - should not raise
    module.run(log_dir)

    captured = capsys.readouterr()
    assert module.TITLE in captured.out


# --- HTTP error drill-down modules (not in top-level registry) ---------------
# These modules are reached via Response Code Analysis drill-down but each
# exposes run(log_dir) and must be tested against CW-delivered data.

from modules.alb_access_logs import (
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

_ALB_HTTP_ERROR_MODULES = [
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
]
_ALB_HTTP_ERROR_IDS = [mod.__name__.split('.')[-1] for mod in _ALB_HTTP_ERROR_MODULES]


def _alb_access_json_records_all_errors():
    """Build ALB access log JSON records covering every HTTP error code.

    Includes both ALB-generated errors (target_status_code='-') and
    target-generated errors for the codes that split by origin (400, 500, 502,
    503, 504).
    """
    base = {
        'type': 'http', 'time': '2024-03-15T14:55:00.123456Z',
        'elb': 'app/my-alb/abc123def456',
        'client_ip': '192.168.1.1', 'client_port': '12345',
        'target_ip': '10.0.0.1', 'target_port': '80',
        'request_processing_time': '0.001', 'target_processing_time': '0.010',
        'response_processing_time': '0.000', 'elb_status_code': '200',
        'target_status_code': '200', 'received_bytes': '100', 'sent_bytes': '512',
        'request_verb': 'GET', 'request_url': 'http://example.com:80/index.html',
        'request_proto': 'HTTP/1.1', 'user_agent': 'curl/7.68.0',
        'ssl_cipher': '-', 'ssl_protocol': '-',
        'target_group_arn': 'arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg-test/abc123',
        'trace_id': 'Root=1-abc-def', 'domain_name': '-', 'chosen_cert_arn': '-',
        'matched_rule_priority': '0', 'request_creation_time': '2024-03-15T14:55:00.122456Z',
        'actions_executed': 'forward', 'redirect_url': '-', 'lambda_error_reason': '-',
        'target_port_list': '10.0.0.1:80', 'target_status_code_list': '200',
        'classification': '-', 'classification_reason': '-', 'conn_trace_id': 'conn123',
    }

    records = []

    # ALB-generated errors (target_status_code = '-', target_processing_time = '-1')
    alb_generated_codes = [
        '400', '401', '403', '405', '408', '413', '414', '460',
        '463', '464', '500', '501', '502', '503', '504', '505', '507', '561',
    ]
    for i, code in enumerate(alb_generated_codes):
        r = base.copy()
        r['time'] = f'2024-03-15T14:{55 + i // 60:02d}:{i % 60:02d}.123456Z'
        r['request_creation_time'] = f'2024-03-15T14:{55 + i // 60:02d}:{i % 60:02d}.122456Z'
        r['elb_status_code'] = code
        r['target_status_code'] = '-'
        r['target_processing_time'] = '-1'
        r['client_ip'] = f'192.168.1.{10 + i}'
        r['client_port'] = str(10000 + i)
        records.append(r)

    # Target-generated errors for codes that split by origin
    target_generated_codes = ['400', '500', '502', '503', '504']
    for i, code in enumerate(target_generated_codes):
        r = base.copy()
        r['time'] = f'2024-03-15T14:56:{30 + i:02d}.123456Z'
        r['request_creation_time'] = f'2024-03-15T14:56:{30 + i:02d}.122456Z'
        r['elb_status_code'] = code
        r['target_status_code'] = code
        r['target_status_code_list'] = code
        r['target_processing_time'] = '0.050'
        r['client_ip'] = f'10.1.1.{20 + i}'
        r['client_port'] = str(20000 + i)
        r['target_ip'] = f'10.0.0.{2 + i}'
        r['target_port_list'] = f'10.0.0.{2 + i}:80'
        records.append(r)

    # A few healthy 200 records for context
    for i in range(3):
        r = base.copy()
        r['time'] = f'2024-03-15T14:57:{i:02d}.123456Z'
        r['request_creation_time'] = f'2024-03-15T14:57:{i:02d}.122456Z'
        r['client_ip'] = f'172.16.0.{i + 1}'
        r['client_port'] = str(30000 + i)
        records.append(r)

    return records


@pytest.mark.parametrize("module", _ALB_HTTP_ERROR_MODULES, ids=_ALB_HTTP_ERROR_IDS)
def test_alb_http_error_module_e2e(module, tmp_path, monkeypatch, capsys):
    """Each ALB HTTP error drill-down module runs without error against CW-delivered data."""
    records = _alb_access_json_records_all_errors()
    log_dir = _build_cw_log_dir_access(tmp_path, monkeypatch, records)

    # Verify log file was created
    files = os.listdir(log_dir)
    assert len(files) == 1
    assert files[0].endswith('.log.gz')

    # Run the module - should not raise
    module.run(log_dir)

    captured = capsys.readouterr()
    # Every module prints its TITLE somewhere in the output
    assert module.TITLE in captured.out
