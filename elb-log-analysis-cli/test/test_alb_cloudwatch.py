"""Tests for ALB CloudWatch Logs discovery and download paths."""

import gzip
import json
import os
import sys
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from downloader import (
    list_albs_with_cw_logging,
    download_logs_from_cloudwatch,
    AWSError,
    _format_alb_access_log_record,
    _format_alb_connection_log_record,
    _format_simple_record,
    _parse_problem_timestamp,
    _ALB_HEALTH_CHECK_LOG_FIELD_ORDER,
)

from modules.parser_common import get_node_ip
from modules.alb_access_logs.parser import parse_line as parse_access_line
from modules.alb_connection_logs.parser import parse_line as parse_connection_line
from modules.alb_health_check_logs.parser import parse_line as parse_health_check_line


# --- Fixtures ----------------------------------------------------------------

@pytest.fixture
def mock_alb_delivery_sources_access():
    """Mock response for describe_delivery_sources with ALB access log source."""
    return {
        'deliverySources': [
            {
                'name': 'my-alb-access-source',
                'arn': 'arn:aws:logs:us-east-1:123456789012:delivery-source:my-alb-access-source',
                'resourceArns': ['arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/abc123def456'],
                'service': 'elasticloadbalancing',
                'logType': 'ALB_ACCESS_LOGS',
            },
        ],
        'nextToken': None,
    }


@pytest.fixture
def mock_alb_delivery_sources_all_types():
    """Mock response with all three ALB log types."""
    return {
        'deliverySources': [
            {
                'name': 'my-alb-access-source',
                'arn': 'arn:aws:logs:us-east-1:123456789012:delivery-source:my-alb-access-source',
                'resourceArns': ['arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/abc123def456'],
                'service': 'elasticloadbalancing',
                'logType': 'ALB_ACCESS_LOGS',
            },
            {
                'name': 'my-alb-connection-source',
                'arn': 'arn:aws:logs:us-east-1:123456789012:delivery-source:my-alb-connection-source',
                'resourceArns': ['arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/abc123def456'],
                'service': 'elasticloadbalancing',
                'logType': 'ALB_CONNECTION_LOGS',
            },
            {
                'name': 'my-alb-hc-source',
                'arn': 'arn:aws:logs:us-east-1:123456789012:delivery-source:my-alb-hc-source',
                'resourceArns': ['arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/abc123def456'],
                'service': 'elasticloadbalancing',
                'logType': 'ALB_HEALTH_CHECK_LOGS',
            },
        ],
        'nextToken': None,
    }


@pytest.fixture
def mock_alb_deliveries_access():
    """Mock response for describe_deliveries for ALB access log source."""
    return {
        'deliveries': [
            {
                'id': 'delivery-access-123',
                'deliverySourceName': 'my-alb-access-source',
                'deliveryDestinationArn': 'arn:aws:logs:us-east-1:123456789012:delivery-destination:my-access-dest',
                'deliveryDestinationType': 'CWL',
            },
        ],
        'nextToken': None,
    }


@pytest.fixture
def mock_alb_deliveries_all_types():
    """Mock response for describe_deliveries for all ALB log types."""
    return {
        'deliveries': [
            {
                'id': 'delivery-access-123',
                'deliverySourceName': 'my-alb-access-source',
                'deliveryDestinationArn': 'arn:aws:logs:us-east-1:123456789012:delivery-destination:my-access-dest',
                'deliveryDestinationType': 'CWL',
            },
            {
                'id': 'delivery-conn-456',
                'deliverySourceName': 'my-alb-connection-source',
                'deliveryDestinationArn': 'arn:aws:logs:us-east-1:123456789012:delivery-destination:my-conn-dest',
                'deliveryDestinationType': 'CWL',
            },
            {
                'id': 'delivery-hc-789',
                'deliverySourceName': 'my-alb-hc-source',
                'deliveryDestinationArn': 'arn:aws:logs:us-east-1:123456789012:delivery-destination:my-hc-dest',
                'deliveryDestinationType': 'CWL',
            },
        ],
        'nextToken': None,
    }


@pytest.fixture
def mock_alb_destination_access():
    """Mock response for get_delivery_destination (access logs)."""
    return {
        'deliveryDestination': {
            'name': 'my-access-dest',
            'arn': 'arn:aws:logs:us-east-1:123456789012:delivery-destination:my-access-dest',
            'deliveryDestinationType': 'CWL',
            'outputFormat': 'plain',
            'deliveryDestinationConfiguration': {
                'destinationResourceArn': 'arn:aws:logs:us-east-1:123456789012:log-group:/aws/vendedlogs/alb/my-alb/access:*',
            },
        },
    }


def _make_destination_response(dest_name, log_group, output_format='plain'):
    """Helper to build a get_delivery_destination response."""
    return {
        'deliveryDestination': {
            'name': dest_name,
            'arn': f'arn:aws:logs:us-east-1:123456789012:delivery-destination:{dest_name}',
            'deliveryDestinationType': 'CWL',
            'outputFormat': output_format,
            'deliveryDestinationConfiguration': {
                'destinationResourceArn': f'arn:aws:logs:us-east-1:123456789012:log-group:{log_group}:*',
            },
        },
    }


@pytest.fixture
def cw_alb_access_lb_info():
    """Sample lb_info dict for ALB access log CloudWatch download."""
    return {
        'name': 'app/my-alb/abc123def456',
        'arn': 'arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/abc123def456',
        'lb_type': 'alb',
        'log_source': 'cloudwatch',
        'log_group_name': '/aws/vendedlogs/alb/my-alb/access',
        'output_format': 'plain',
        'log_type': 'access',
    }


@pytest.fixture
def cw_alb_connection_lb_info():
    """Sample lb_info dict for ALB connection log CloudWatch download."""
    return {
        'name': 'app/my-alb/abc123def456',
        'arn': 'arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/abc123def456',
        'lb_type': 'alb',
        'log_source': 'cloudwatch',
        'log_group_name': '/aws/vendedlogs/alb/my-alb/connection',
        'output_format': 'json',
        'log_type': 'connection',
    }


@pytest.fixture
def cw_alb_health_check_lb_info():
    """Sample lb_info dict for ALB health check log CloudWatch download."""
    return {
        'name': 'app/my-alb/abc123def456',
        'arn': 'arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/abc123def456',
        'lb_type': 'alb',
        'log_source': 'cloudwatch',
        'log_group_name': '/aws/vendedlogs/alb/my-alb/healthcheck',
        'output_format': 'json',
        'log_type': 'health_check',
    }


# --- Discovery tests ---------------------------------------------------------

@patch('downloader.boto3.client')
def test_list_albs_finds_alb_access(mock_boto_client, mock_alb_delivery_sources_access, mock_alb_deliveries_access, mock_alb_destination_access):
    """Discovery finds an ALB with access log CW logging enabled."""
    client = MagicMock()
    mock_boto_client.return_value = client

    client.get_paginator.side_effect = lambda op: {
        'describe_delivery_sources': MagicMock(paginate=MagicMock(return_value=[mock_alb_delivery_sources_access])),
        'describe_deliveries': MagicMock(paginate=MagicMock(return_value=[mock_alb_deliveries_access])),
    }[op]
    client.get_delivery_destination.return_value = mock_alb_destination_access

    results = list_albs_with_cw_logging('us-east-1')

    assert len(results) == 1
    assert results[0]['name'] == 'app/my-alb/abc123def456'
    assert results[0]['lb_type'] == 'alb'
    assert results[0]['log_source'] == 'cloudwatch'
    assert results[0]['log_group_name'] == '/aws/vendedlogs/alb/my-alb/access'
    assert results[0]['output_format'] == 'plain'
    assert results[0]['log_type'] == 'access'


@patch('downloader.boto3.client')
def test_list_albs_returns_all_log_types(mock_boto_client, mock_alb_delivery_sources_all_types, mock_alb_deliveries_all_types):
    """Discovery returns access, connection, and health_check log types."""
    client = MagicMock()
    mock_boto_client.return_value = client

    dest_responses = {
        'my-access-dest': _make_destination_response('my-access-dest', '/aws/vendedlogs/alb/my-alb/access'),
        'my-conn-dest': _make_destination_response('my-conn-dest', '/aws/vendedlogs/alb/my-alb/connection'),
        'my-hc-dest': _make_destination_response('my-hc-dest', '/aws/vendedlogs/alb/my-alb/healthcheck'),
    }

    client.get_paginator.side_effect = lambda op: {
        'describe_delivery_sources': MagicMock(paginate=MagicMock(return_value=[mock_alb_delivery_sources_all_types])),
        'describe_deliveries': MagicMock(paginate=MagicMock(return_value=[mock_alb_deliveries_all_types])),
    }[op]
    client.get_delivery_destination.side_effect = lambda name: dest_responses[name]

    results = list_albs_with_cw_logging('us-east-1')

    assert len(results) == 3
    log_types = {r['log_type'] for r in results}
    assert log_types == {'access', 'connection', 'health_check'}


@patch('downloader.boto3.client')
def test_list_albs_target_log_type_filters(mock_boto_client, mock_alb_delivery_sources_all_types, mock_alb_deliveries_all_types):
    """target_log_type parameter filters to only the requested log type."""
    client = MagicMock()
    mock_boto_client.return_value = client

    dest_responses = {
        'my-conn-dest': _make_destination_response('my-conn-dest', '/aws/vendedlogs/alb/my-alb/connection'),
    }

    client.get_paginator.side_effect = lambda op: {
        'describe_delivery_sources': MagicMock(paginate=MagicMock(return_value=[mock_alb_delivery_sources_all_types])),
        'describe_deliveries': MagicMock(paginate=MagicMock(return_value=[mock_alb_deliveries_all_types])),
    }[op]
    client.get_delivery_destination.side_effect = lambda name: dest_responses.get(name, _make_destination_response(name, '/aws/vendedlogs/alb/my-alb/dummy'))

    results = list_albs_with_cw_logging('us-east-1', target_log_type='connection')

    assert len(results) == 1
    assert results[0]['log_type'] == 'connection'


@patch('downloader.boto3.client')
def test_list_albs_skips_inactive_source(mock_boto_client):
    """Discovery skips inactive delivery sources."""
    client = MagicMock()
    mock_boto_client.return_value = client

    client.get_paginator.return_value.paginate.return_value = [{
        'deliverySources': [
            {
                'name': 'dead-source',
                'resourceArns': ['arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/dead-alb/000'],
                'logType': 'ALB_ACCESS_LOGS',
                'status': 'INACTIVE',
            },
        ],
    }]

    results = list_albs_with_cw_logging('us-east-1')
    assert results == []


@patch('downloader.boto3.client')
def test_list_albs_skips_non_default_delimiter(mock_boto_client, mock_alb_delivery_sources_access, mock_alb_destination_access):
    """Discovery skips deliveries with non-default field delimiters."""
    client = MagicMock()
    mock_boto_client.return_value = client

    deliveries_with_tab = {
        'deliveries': [{
            'id': 'delivery-access-123',
            'deliverySourceName': 'my-alb-access-source',
            'deliveryDestinationArn': 'arn:aws:logs:us-east-1:123456789012:delivery-destination:my-access-dest',
            'deliveryDestinationType': 'CWL',
            'fieldDelimiter': '\t',
        }],
    }

    client.get_paginator.side_effect = lambda op: {
        'describe_delivery_sources': MagicMock(paginate=MagicMock(return_value=[mock_alb_delivery_sources_access])),
        'describe_deliveries': MagicMock(paginate=MagicMock(return_value=[deliveries_with_tab])),
    }[op]

    results = list_albs_with_cw_logging('us-east-1')
    assert results == []


@patch('downloader.boto3.client')
def test_list_albs_skips_non_cwl_destination(mock_boto_client, mock_alb_delivery_sources_access):
    """Discovery skips deliveries with non-CWL destination types."""
    client = MagicMock()
    mock_boto_client.return_value = client

    deliveries_s3 = {
        'deliveries': [{
            'id': 'delivery-s3-123',
            'deliverySourceName': 'my-alb-access-source',
            'deliveryDestinationArn': 'arn:aws:logs:us-east-1:123456789012:delivery-destination:my-s3-dest',
            'deliveryDestinationType': 'S3',
        }],
    }

    client.get_paginator.side_effect = lambda op: {
        'describe_delivery_sources': MagicMock(paginate=MagicMock(return_value=[mock_alb_delivery_sources_access])),
        'describe_deliveries': MagicMock(paginate=MagicMock(return_value=[deliveries_s3])),
    }[op]

    results = list_albs_with_cw_logging('us-east-1')
    assert results == []


@patch('downloader.boto3.client')
def test_list_albs_access_denied_returns_empty(mock_boto_client):
    """Returns empty list on AccessDeniedException (graceful fallback)."""
    import botocore.exceptions
    client = MagicMock()
    mock_boto_client.return_value = client

    error_response = {'Error': {'Code': 'AccessDeniedException', 'Message': 'denied'}}
    client.get_paginator.side_effect = botocore.exceptions.ClientError(error_response, 'DescribeDeliverySources')

    results = list_albs_with_cw_logging('us-east-1')
    assert results == []


@patch('downloader.boto3.client')
def test_list_albs_dedup_prefers_plain_over_json(mock_boto_client):
    """Deduplication prefers plain output format over json for same ARN+log_type."""
    client = MagicMock()
    mock_boto_client.return_value = client

    # Two sources for same ALB access logs - one json delivery, one plain delivery
    sources = {
        'deliverySources': [
            {
                'name': 'alb-source-json',
                'resourceArns': ['arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/abc123def456'],
                'logType': 'ALB_ACCESS_LOGS',
            },
            {
                'name': 'alb-source-plain',
                'resourceArns': ['arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/abc123def456'],
                'logType': 'ALB_ACCESS_LOGS',
            },
        ],
    }

    deliveries = {
        'deliveries': [
            {
                'id': 'delivery-json',
                'deliverySourceName': 'alb-source-json',
                'deliveryDestinationArn': 'arn:aws:logs:us-east-1:123456789012:delivery-destination:json-dest',
                'deliveryDestinationType': 'CWL',
            },
            {
                'id': 'delivery-plain',
                'deliverySourceName': 'alb-source-plain',
                'deliveryDestinationArn': 'arn:aws:logs:us-east-1:123456789012:delivery-destination:plain-dest',
                'deliveryDestinationType': 'CWL',
            },
        ],
    }

    dest_responses = {
        'json-dest': _make_destination_response('json-dest', '/aws/vendedlogs/alb/my-alb/access-json', output_format='json'),
        'plain-dest': _make_destination_response('plain-dest', '/aws/vendedlogs/alb/my-alb/access-plain', output_format='plain'),
    }

    client.get_paginator.side_effect = lambda op: {
        'describe_delivery_sources': MagicMock(paginate=MagicMock(return_value=[sources])),
        'describe_deliveries': MagicMock(paginate=MagicMock(return_value=[deliveries])),
    }[op]
    client.get_delivery_destination.side_effect = lambda name: dest_responses[name]

    results = list_albs_with_cw_logging('us-east-1')

    assert len(results) == 1
    assert results[0]['output_format'] == 'plain'
    assert results[0]['log_group_name'] == '/aws/vendedlogs/alb/my-alb/access-plain'


@patch('downloader.boto3.client')
def test_list_albs_populates_log_type_output_format_log_group(mock_boto_client, mock_alb_delivery_sources_access, mock_alb_deliveries_access, mock_alb_destination_access):
    """Verifies log_type, output_format, and log_group_name are populated correctly."""
    client = MagicMock()
    mock_boto_client.return_value = client

    client.get_paginator.side_effect = lambda op: {
        'describe_delivery_sources': MagicMock(paginate=MagicMock(return_value=[mock_alb_delivery_sources_access])),
        'describe_deliveries': MagicMock(paginate=MagicMock(return_value=[mock_alb_deliveries_access])),
    }[op]
    client.get_delivery_destination.return_value = mock_alb_destination_access

    results = list_albs_with_cw_logging('us-east-1')

    assert len(results) == 1
    r = results[0]
    assert r['log_type'] == 'access'
    assert r['output_format'] == 'plain'
    assert r['log_group_name'] == '/aws/vendedlogs/alb/my-alb/access'
    assert r['arn'] == 'arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/abc123def456'


# --- Download tests ----------------------------------------------------------

@patch('downloader.boto3.client')
def test_download_alb_access_plain_passthrough(mock_boto_client, cw_alb_access_lb_info, tmp_path, monkeypatch):
    """Downloads plain format ALB access log entries and writes .log.gz file."""
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))

    client = MagicMock()
    mock_boto_client.return_value = client

    plain_line = (
        'http 2024-03-15T14:55:00.123456Z app/my-alb/abc123def456 '
        '192.168.1.1:12345 10.0.0.1:80 0.001 0.010 0.000 200 200 '
        '100 512 "GET http://example.com:80/ HTTP/1.1" '
        '"curl/7.68.0" - - '
        'arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg/abc123 '
        '"Root=1-abc-def" "-" "-" 0 2024-03-15T14:55:00.122456Z "forward" "-" "-" '
        '"10.0.0.1:80" "200" "-" "-" conn123'
    )
    client.filter_log_events.return_value = {
        'events': [{'message': plain_line, 'timestamp': 1710510900000}],
    }

    log_dir = download_logs_from_cloudwatch(
        cw_alb_access_lb_info, '2024-03-15T14:55:00', padding_minutes=5,
        region='us-east-1', folder_label='alb-access-logs',
    )

    files = os.listdir(log_dir)
    assert len(files) == 1
    assert files[0].endswith('.log.gz')

    with gzip.open(os.path.join(log_dir, files[0]), 'rt') as f:
        content = f.read().strip()
    assert content == plain_line


@patch('downloader.boto3.client')
def test_download_alb_access_json_converts(mock_boto_client, cw_alb_access_lb_info, tmp_path, monkeypatch):
    """Downloads JSON format ALB access log entries and converts to plain text."""
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))
    cw_alb_access_lb_info['output_format'] = 'json'

    client = MagicMock()
    mock_boto_client.return_value = client

    json_record = {
        'type': 'http', 'time': '2024-03-15T14:55:00.123456Z',
        'elb': 'app/my-alb/abc123def456',
        'client_ip': '192.168.1.1', 'client_port': '12345',
        'target_ip': '10.0.0.1', 'target_port': '80',
        'request_processing_time': '0.001', 'target_processing_time': '0.010',
        'response_processing_time': '0.000', 'elb_status_code': '200',
        'target_status_code': '200', 'received_bytes': '100', 'sent_bytes': '512',
        'request_verb': 'GET', 'request_url': 'http://example.com:80/',
        'request_proto': 'HTTP/1.1', 'user_agent': 'curl/7.68.0',
        'ssl_cipher': '-', 'ssl_protocol': '-',
        'target_group_arn': 'arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg/abc123',
        'trace_id': 'Root=1-abc-def', 'domain_name': '-', 'chosen_cert_arn': '-',
        'matched_rule_priority': '0', 'request_creation_time': '2024-03-15T14:55:00.122456Z',
        'actions_executed': 'forward', 'redirect_url': '-', 'lambda_error_reason': '-',
        'target_port_list': '10.0.0.1:80', 'target_status_code_list': '200',
        'classification': '-', 'classification_reason': '-', 'conn_trace_id': 'conn123',
    }
    client.filter_log_events.return_value = {
        'events': [{'message': json.dumps(json_record), 'timestamp': 1710510900000}],
    }

    log_dir = download_logs_from_cloudwatch(
        cw_alb_access_lb_info, '2024-03-15T14:55:00', padding_minutes=5,
        region='us-east-1', folder_label='alb-access-logs',
        format_record=_format_alb_access_log_record,
    )

    with gzip.open(os.path.join(log_dir, os.listdir(log_dir)[0]), 'rt') as f:
        content = f.read().strip()

    # Verify key fields in the converted line
    assert content.startswith('http 2024-03-15T14:55:00.123456Z app/my-alb/abc123def456')
    assert '192.168.1.1:12345' in content
    assert '10.0.0.1:80' in content
    assert '"GET http://example.com:80/ HTTP/1.1"' in content
    assert '"curl/7.68.0"' in content
    assert 'conn123' in content


@patch('downloader.boto3.client')
def test_download_alb_connection_json_converts(mock_boto_client, cw_alb_connection_lb_info, tmp_path, monkeypatch):
    """Downloads JSON format ALB connection log entries and converts to plain text."""
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))

    client = MagicMock()
    mock_boto_client.return_value = client

    json_record = {
        'time': '2024-03-15T14:55:00.123456Z',
        'client_ip': '192.168.1.1', 'client_port': '12345',
        'listener_port': '443', 'tls_protocol': 'TLSv1.2',
        'tls_cipher': 'ECDHE-RSA-AES128-GCM-SHA256',
        'tls_handshake_time': '0.004',
        'leaf_client_cert_subject': 'CN=client.example.com',
        'leaf_client_cert_validity': '2025-12-31T23:59:59Z',
        'leaf_client_cert_serial_number': 'AB:CD:EF:01',
        'tls_verify_status': 'Success',
        'conn_trace_id': 'conn-trace-abc123',
        'tls_keyexchange': 'secp256r1',
    }
    client.filter_log_events.return_value = {
        'events': [{'message': json.dumps(json_record), 'timestamp': 1710510900000}],
    }

    log_dir = download_logs_from_cloudwatch(
        cw_alb_connection_lb_info, '2024-03-15T14:55:00', padding_minutes=5,
        region='us-east-1', folder_label='alb-connection-logs',
        format_record=_format_alb_connection_log_record,
    )

    with gzip.open(os.path.join(log_dir, os.listdir(log_dir)[0]), 'rt') as f:
        content = f.read().strip()

    # leaf_client_cert_subject should be quoted
    assert '"CN=client.example.com"' in content
    assert '2024-03-15T14:55:00.123456Z' in content
    assert 'ECDHE-RSA-AES128-GCM-SHA256' in content
    assert 'conn-trace-abc123' in content
    fields = content.split(' ')
    # Only holds because test's leaf_client_cert_subject has no spaces (quoted in real logs).
    # elb and ip_address are absent from this record, so they reconstruct as trailing '-' '-'.
    assert len(fields) == 15


@patch('downloader.boto3.client')
def test_download_alb_health_check_json_converts(mock_boto_client, cw_alb_health_check_lb_info, tmp_path, monkeypatch):
    """Downloads JSON format ALB health check log entries and converts to plain text."""
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))

    client = MagicMock()
    mock_boto_client.return_value = client

    json_record = {
        'type': 'http',
        'time': '2024-03-15T14:55:00.123456Z',
        'target_health_check_latency': '0.025',
        'target': '10.0.0.1:80',
        'target_group': 'arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg/abc123',
        'target_health_status': 'unhealthy',
        'target_status_code': '503',
        'target_health_reason_code': 'Target.ResponseCodeMismatch',
    }
    client.filter_log_events.return_value = {
        'events': [{'message': json.dumps(json_record), 'timestamp': 1710510900000}],
    }

    log_dir = download_logs_from_cloudwatch(
        cw_alb_health_check_lb_info, '2024-03-15T14:55:00', padding_minutes=5,
        region='us-east-1', folder_label='alb-health-check-logs',
        format_record=lambda r: _format_simple_record(r, _ALB_HEALTH_CHECK_LOG_FIELD_ORDER),
    )

    with gzip.open(os.path.join(log_dir, os.listdir(log_dir)[0]), 'rt') as f:
        content = f.read().strip()

    # elb and ip_address are absent from this record, so they reconstruct as trailing '-' '-'.
    assert content == 'http 2024-03-15T14:55:00.123456Z 0.025 10.0.0.1:80 arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg/abc123 unhealthy 503 Target.ResponseCodeMismatch - -'


@patch('downloader.boto3.client')
def test_download_alb_empty_window(mock_boto_client, cw_alb_access_lb_info, tmp_path, monkeypatch):
    """Returns empty directory when no events in time window."""
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))

    client = MagicMock()
    mock_boto_client.return_value = client
    client.filter_log_events.return_value = {'events': []}

    log_dir = download_logs_from_cloudwatch(
        cw_alb_access_lb_info, '2024-03-15T14:55:00', padding_minutes=5,
        region='us-east-1', folder_label='alb-access-logs',
    )
    assert os.listdir(log_dir) == []


@patch('downloader.boto3.client')
def test_download_alb_deleted_log_group_raises(mock_boto_client, cw_alb_access_lb_info, tmp_path, monkeypatch):
    """Raises AWSError when log group has been deleted."""
    import botocore.exceptions
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))

    client = MagicMock()
    mock_boto_client.return_value = client

    error_response = {'Error': {'Code': 'ResourceNotFoundException', 'Message': 'not found'}}
    client.filter_log_events.side_effect = botocore.exceptions.ClientError(error_response, 'FilterLogEvents')

    with pytest.raises(AWSError, match="Log group not found"):
        download_logs_from_cloudwatch(
            cw_alb_access_lb_info, '2024-03-15T14:55:00', padding_minutes=5,
            region='us-east-1', folder_label='alb-access-logs',
        )


@patch('downloader.boto3.client')
def test_download_alb_paginates(mock_boto_client, cw_alb_access_lb_info, tmp_path, monkeypatch):
    """Paginates through multiple pages of results."""
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))

    client = MagicMock()
    mock_boto_client.return_value = client

    plain_line = (
        'http 2024-03-15T14:55:00.123456Z app/my-alb/abc123def456 '
        '192.168.1.1:12345 10.0.0.1:80 0.001 0.010 0.000 200 200 '
        '100 512 "GET http://example.com:80/ HTTP/1.1" '
        '"curl/7.68.0" - - '
        'arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg/abc123 '
        '"Root=1-abc-def" "-" "-" 0 2024-03-15T14:55:00.122456Z "forward" "-" "-" '
        '"10.0.0.1:80" "200" "-" "-" conn123'
    )
    client.filter_log_events.side_effect = [
        {'events': [{'message': plain_line, 'timestamp': 1710510900000}], 'nextToken': 'page2'},
        {'events': [{'message': plain_line, 'timestamp': 1710510901000}], 'nextToken': 'page3'},
        {'events': [{'message': plain_line, 'timestamp': 1710510902000}]},
    ]

    log_dir = download_logs_from_cloudwatch(
        cw_alb_access_lb_info, '2024-03-15T14:55:00', padding_minutes=5,
        region='us-east-1', folder_label='alb-access-logs',
    )

    with gzip.open(os.path.join(log_dir, os.listdir(log_dir)[0]), 'rt') as f:
        lines = f.read().strip().split('\n')
    assert len(lines) == 3


@patch('downloader.boto3.client')
def test_download_alb_skips_delivery_validation_stream(mock_boto_client, cw_alb_access_lb_info, tmp_path, monkeypatch):
    """Excludes the AWS-injected delivery-validation stream from the downloaded logs."""
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))

    client = MagicMock()
    mock_boto_client.return_value = client

    real_line = (
        'http 2024-03-15T14:55:00.123456Z app/my-alb/abc123def456 '
        '192.168.1.1:12345 10.0.0.1:80 0.001 0.010 0.000 200 200 '
        '100 512 "GET http://example.com:80/ HTTP/1.1" '
        '"curl/7.68.0" - - '
        'arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg/abc123 '
        '"Root=1-abc-def" "-" "-" 0 2024-03-15T14:55:00.122456Z "forward" "-" "-" '
        '"10.0.0.1:80" "200" "-" "-" conn123'
    )
    validation_message = (
        'Permissions are set correctly to allow AWS CloudWatch Logs to write '
        'into your logs while creating a subscription.'
    )
    client.filter_log_events.return_value = {
        'events': [
            {
                'message': real_line,
                'timestamp': 1710510900000,
                'logStreamName': 'ALB_Access_Logs/app/my-alb/abc123def456',
            },
            {
                'message': validation_message,
                'timestamp': 1710510901000,
                'logStreamName': 'log_stream_created_by_aws_to_validate_log_delivery_subscriptions',
            },
        ],
    }

    log_dir = download_logs_from_cloudwatch(
        cw_alb_access_lb_info, '2024-03-15T14:55:00', padding_minutes=5,
        region='us-east-1', folder_label='alb-access-logs',
    )

    with gzip.open(os.path.join(log_dir, os.listdir(log_dir)[0]), 'rt') as f:
        lines = f.read().strip().split('\n')

    assert lines == [real_line]
    assert validation_message not in '\n'.join(lines)


# --- JSON-delivery node-IP reconstruction tests ------------------------------
#
# JSON-delivered ALB logs must reconstruct to plain lines whose FINAL token is the
# delivering node's ip_address, so per-node report breakdowns resolve the node IP
# via modules.parser_common.get_node_ip (which reads the last token) instead of
# falling back to 'unknown'. CloudWatch writes a single file with no per-node
# filename, so the in-line ip_address is the only node-IP source.

_NODE_IP = '10.0.5.42'


def _read_single_line(log_dir):
    """Read back the one reconstructed line from the produced .log.gz."""
    files = os.listdir(log_dir)
    assert len(files) == 1
    with gzip.open(os.path.join(log_dir, files[0]), 'rt') as f:
        return f.read().strip()


def _access_json_record():
    return {
        'type': 'http', 'time': '2024-03-15T14:55:00.123456Z',
        'elb': 'app/my-alb/abc123def456',
        'client_ip': '192.168.1.1', 'client_port': '12345',
        'target_ip': '10.0.0.1', 'target_port': '80',
        'request_processing_time': '0.001', 'target_processing_time': '0.010',
        'response_processing_time': '0.000', 'elb_status_code': '200',
        'target_status_code': '200', 'received_bytes': '100', 'sent_bytes': '512',
        'request_verb': 'GET', 'request_url': 'http://example.com:80/',
        'request_proto': 'HTTP/1.1', 'user_agent': 'curl/7.68.0',
        'ssl_cipher': '-', 'ssl_protocol': '-',
        'target_group_arn': 'arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg/abc123',
        'trace_id': 'Root=1-abc-def', 'domain_name': '-', 'chosen_cert_arn': '-',
        'matched_rule_priority': '0', 'request_creation_time': '2024-03-15T14:55:00.122456Z',
        'actions_executed': 'forward', 'redirect_url': '-', 'lambda_error_reason': '-',
        'target_port_list': '10.0.0.1:80', 'target_status_code_list': '200',
        'classification': '-', 'classification_reason': '-', 'conn_trace_id': 'conn123',
        'transformed_host': '-', 'transformed_uri': '-', 'request_transform_status': '-',
        'ip_address': _NODE_IP,
    }


def _connection_json_record():
    return {
        'time': '2024-03-15T14:55:00.123456Z',
        'client_ip': '192.168.1.1', 'client_port': '12345',
        'listener_port': '443', 'tls_protocol': 'TLSv1.2',
        'tls_cipher': 'ECDHE-RSA-AES128-GCM-SHA256',
        'tls_handshake_time': '0.004',
        'leaf_client_cert_subject': 'CN=client.example.com',
        'leaf_client_cert_validity': '2025-12-31T23:59:59Z',
        'leaf_client_cert_serial_number': 'ABCDEF01',
        'tls_verify_status': 'Success',
        'conn_trace_id': 'conn-trace-abc123',
        'tls_keyexchange': 'secp256r1',
        'elb': 'app/my-alb/abc123def456',
        'ip_address': _NODE_IP,
    }


def _health_check_json_record():
    return {
        'type': 'http',
        'time': '2024-03-15T14:55:00.123456Z',
        'target_health_check_latency': '0.025',
        'target': '10.0.0.1:80',
        'target_group': 'HCLogsTestIPs',
        'target_health_status': 'unhealthy',
        'target_status_code': '503',
        'target_health_reason_code': 'Target.ResponseCodeMismatch',
        'elb': 'app/my-alb/abc123def456',
        'ip_address': _NODE_IP,
    }


@patch('downloader.boto3.client')
def test_download_alb_access_json_node_ip_is_trailing(mock_boto_client, cw_alb_access_lb_info, tmp_path, monkeypatch):
    """Access JSON reconstruction ends with ip_address so get_node_ip resolves the node IP."""
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))
    cw_alb_access_lb_info['output_format'] = 'json'

    client = MagicMock()
    mock_boto_client.return_value = client
    client.filter_log_events.return_value = {
        'events': [{'message': json.dumps(_access_json_record()), 'timestamp': 1710510900000}],
    }

    log_dir = download_logs_from_cloudwatch(
        cw_alb_access_lb_info, '2024-03-15T14:55:00', padding_minutes=5,
        region='us-east-1', folder_label='alb-access-logs',
        format_record=_format_alb_access_log_record,
    )
    line = _read_single_line(log_dir)

    # (a) trailing token is the node IP
    assert line.rsplit(' ', 1)[-1] == _NODE_IP
    # (b) documented field count and ip_address positional index
    fields = parse_access_line(line)
    assert len(fields) == 34
    assert fields[33] == _NODE_IP
    # (c) get_node_ip resolves the node IP (single CW file has no node IP in its name)
    filename = os.listdir(log_dir)[0]
    assert get_node_ip(line, filename) == _NODE_IP


@patch('downloader.boto3.client')
def test_download_alb_access_json_missing_ip_graceful(mock_boto_client, cw_alb_access_lb_info, tmp_path, monkeypatch):
    """Access JSON without ip_address reconstructs with a trailing '-' (graceful)."""
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))
    cw_alb_access_lb_info['output_format'] = 'json'

    record = _access_json_record()
    del record['ip_address']

    client = MagicMock()
    mock_boto_client.return_value = client
    client.filter_log_events.return_value = {
        'events': [{'message': json.dumps(record), 'timestamp': 1710510900000}],
    }

    log_dir = download_logs_from_cloudwatch(
        cw_alb_access_lb_info, '2024-03-15T14:55:00', padding_minutes=5,
        region='us-east-1', folder_label='alb-access-logs',
        format_record=_format_alb_access_log_record,
    )
    line = _read_single_line(log_dir)

    assert line.rsplit(' ', 1)[-1] == '-'
    fields = parse_access_line(line)
    assert len(fields) == 34
    assert fields[33] == '-'


@patch('downloader.boto3.client')
def test_download_alb_connection_json_node_ip_is_trailing(mock_boto_client, cw_alb_connection_lb_info, tmp_path, monkeypatch):
    """Connection JSON reconstruction ends with ip_address so get_node_ip resolves the node IP."""
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))

    client = MagicMock()
    mock_boto_client.return_value = client
    client.filter_log_events.return_value = {
        'events': [{'message': json.dumps(_connection_json_record()), 'timestamp': 1710510900000}],
    }

    log_dir = download_logs_from_cloudwatch(
        cw_alb_connection_lb_info, '2024-03-15T14:55:00', padding_minutes=5,
        region='us-east-1', folder_label='alb-connection-logs',
        format_record=_format_alb_connection_log_record,
    )
    line = _read_single_line(log_dir)

    # (a) trailing token is the node IP
    assert line.rsplit(' ', 1)[-1] == _NODE_IP
    # (b) documented field count and ip_address positional index
    fields = parse_connection_line(line)
    assert len(fields) == 15
    assert fields[14] == _NODE_IP
    # (c) get_node_ip resolves the node IP
    filename = os.listdir(log_dir)[0]
    assert get_node_ip(line, filename) == _NODE_IP


@patch('downloader.boto3.client')
def test_download_alb_connection_json_missing_ip_graceful(mock_boto_client, cw_alb_connection_lb_info, tmp_path, monkeypatch):
    """Connection JSON without ip_address reconstructs with a trailing '-' (graceful)."""
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))

    record = _connection_json_record()
    del record['ip_address']

    client = MagicMock()
    mock_boto_client.return_value = client
    client.filter_log_events.return_value = {
        'events': [{'message': json.dumps(record), 'timestamp': 1710510900000}],
    }

    log_dir = download_logs_from_cloudwatch(
        cw_alb_connection_lb_info, '2024-03-15T14:55:00', padding_minutes=5,
        region='us-east-1', folder_label='alb-connection-logs',
        format_record=_format_alb_connection_log_record,
    )
    line = _read_single_line(log_dir)

    assert line.rsplit(' ', 1)[-1] == '-'
    fields = parse_connection_line(line)
    assert len(fields) == 15
    assert fields[14] == '-'


@patch('downloader.boto3.client')
def test_download_alb_health_check_json_node_ip_is_trailing(mock_boto_client, cw_alb_health_check_lb_info, tmp_path, monkeypatch):
    """Health check JSON reconstruction ends with ip_address so get_node_ip resolves the node IP."""
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))

    client = MagicMock()
    mock_boto_client.return_value = client
    client.filter_log_events.return_value = {
        'events': [{'message': json.dumps(_health_check_json_record()), 'timestamp': 1710510900000}],
    }

    log_dir = download_logs_from_cloudwatch(
        cw_alb_health_check_lb_info, '2024-03-15T14:55:00', padding_minutes=5,
        region='us-east-1', folder_label='alb-health-check-logs',
        format_record=lambda r: _format_simple_record(r, _ALB_HEALTH_CHECK_LOG_FIELD_ORDER),
    )
    line = _read_single_line(log_dir)

    # (a) trailing token is the node IP
    assert line.rsplit(' ', 1)[-1] == _NODE_IP
    # (b) documented field count and ip_address positional index
    fields = parse_health_check_line(line)
    assert len(fields) == 10
    assert fields[9] == _NODE_IP
    # (c) get_node_ip resolves the node IP
    filename = os.listdir(log_dir)[0]
    assert get_node_ip(line, filename) == _NODE_IP


@patch('downloader.boto3.client')
def test_download_alb_health_check_json_missing_ip_graceful(mock_boto_client, cw_alb_health_check_lb_info, tmp_path, monkeypatch):
    """Health check JSON without ip_address reconstructs with a trailing '-' (graceful)."""
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))

    record = _health_check_json_record()
    del record['ip_address']

    client = MagicMock()
    mock_boto_client.return_value = client
    client.filter_log_events.return_value = {
        'events': [{'message': json.dumps(record), 'timestamp': 1710510900000}],
    }

    log_dir = download_logs_from_cloudwatch(
        cw_alb_health_check_lb_info, '2024-03-15T14:55:00', padding_minutes=5,
        region='us-east-1', folder_label='alb-health-check-logs',
        format_record=lambda r: _format_simple_record(r, _ALB_HEALTH_CHECK_LOG_FIELD_ORDER),
    )
    line = _read_single_line(log_dir)

    assert line.rsplit(' ', 1)[-1] == '-'
    fields = parse_health_check_line(line)
    assert len(fields) == 10
    assert fields[9] == '-'


# --- Problem timestamp parsing -----------------------------------------------

class TestParseProblemTimestamp:
    def test_z_suffix_matches_offset_form(self):
        # The 'Z' UTC designator must parse to the same instant as '+00:00'.
        # (datetime.fromisoformat rejects a bare 'Z' on Python < 3.11, so the
        # helper normalises it.)
        from datetime import datetime, timezone

        z = _parse_problem_timestamp('2024-03-15T14:30:00Z')
        offset = _parse_problem_timestamp('2024-03-15T14:30:00+00:00')
        assert z == offset
        assert z == datetime(2024, 3, 15, 14, 30, tzinfo=timezone.utc)

    def test_naive_timestamp_forced_to_utc(self):
        from datetime import datetime, timezone

        naive = _parse_problem_timestamp('2024-03-15T14:30:00')
        assert naive == datetime(2024, 3, 15, 14, 30, tzinfo=timezone.utc)

    def test_positive_offset_converted_to_utc(self):
        # A '+05:00' offset means 14:30 local == 09:30 UTC. The helper must
        # convert to the correct instant, not relabel the wall-clock as UTC.
        from datetime import datetime, timezone

        result = _parse_problem_timestamp('2024-03-15T14:30:00+05:00')
        assert result == datetime(2024, 3, 15, 9, 30, tzinfo=timezone.utc)

    def test_negative_offset_converted_to_utc(self):
        # A '-08:00' offset means 14:30 local == 22:30 UTC.
        from datetime import datetime, timezone

        result = _parse_problem_timestamp('2024-03-15T14:30:00-08:00')
        assert result == datetime(2024, 3, 15, 22, 30, tzinfo=timezone.utc)

    def test_public_alias_is_same_parser(self):
        # The CLI gates validate via the public alias; it must be the same
        # single source of truth as the internal parser so the contract cannot
        # drift between the interactive gate, non-interactive gate, and download.
        from downloader import parse_problem_timestamp

        assert parse_problem_timestamp is _parse_problem_timestamp
