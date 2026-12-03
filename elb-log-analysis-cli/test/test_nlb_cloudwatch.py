"""Tests for NLB CloudWatch Logs discovery and download."""

import gzip
import json
import os
import sys
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from downloader import (
    list_nlbs_with_cw_logging,
    download_logs_from_cloudwatch,
    AWSError,
)


# --- Fixtures ----------------------------------------------------------------

@pytest.fixture
def mock_delivery_sources():
    """Mock response for describe_delivery_sources."""
    return {
        'deliverySources': [
            {
                'name': 'my-nlb-source',
                'arn': 'arn:aws:logs:us-east-1:123456789012:delivery-source:my-nlb-source',
                'resourceArns': ['arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/net/my-nlb/abc123def456'],
                'service': 'elasticloadbalancing',
                'logType': 'NLB_ACCESS_LOGS',
            },
        ],
        'nextToken': None,
    }


@pytest.fixture
def mock_deliveries():
    """Mock response for describe_deliveries."""
    return {
        'deliveries': [
            {
                'id': 'delivery123',
                'deliverySourceName': 'my-nlb-source',
                'deliveryDestinationArn': 'arn:aws:logs:us-east-1:123456789012:delivery-destination:my-dest',
                'deliveryDestinationType': 'CWL',
            },
        ],
        'nextToken': None,
    }


@pytest.fixture
def mock_destination():
    """Mock response for get_delivery_destination."""
    return {
        'deliveryDestination': {
            'name': 'my-dest',
            'arn': 'arn:aws:logs:us-east-1:123456789012:delivery-destination:my-dest',
            'deliveryDestinationType': 'CWL',
            'outputFormat': 'plain',
            'deliveryDestinationConfiguration': {
                'destinationResourceArn': 'arn:aws:logs:us-east-1:123456789012:log-group:/aws/vendedlogs/nlb/my-nlb:*',
            },
        },
    }


@pytest.fixture
def cw_lb_info():
    """Sample lb_info dict for CloudWatch download."""
    return {
        'name': 'net/my-nlb/abc123def456',
        'arn': 'arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/net/my-nlb/abc123def456',
        'lb_type': 'nlb',
        'log_source': 'cloudwatch',
        'log_group_name': '/aws/vendedlogs/nlb/my-nlb',
        'output_format': 'plain',
    }


# --- Discovery tests ---------------------------------------------------------

@patch('downloader.boto3.client')
def test_list_nlbs_with_cw_logging_finds_nlb(mock_boto_client, mock_delivery_sources, mock_deliveries, mock_destination):
    """Discovery finds an NLB with CW logging enabled."""
    client = MagicMock()
    mock_boto_client.return_value = client

    client.get_paginator.side_effect = lambda op: {
        'describe_delivery_sources': MagicMock(paginate=MagicMock(return_value=[mock_delivery_sources])),
        'describe_deliveries': MagicMock(paginate=MagicMock(return_value=[mock_deliveries])),
    }[op]
    client.get_delivery_destination.return_value = mock_destination

    results = list_nlbs_with_cw_logging('us-east-1')

    assert len(results) == 1
    assert results[0]['name'] == 'net/my-nlb/abc123def456'
    assert results[0]['log_source'] == 'cloudwatch'
    assert results[0]['log_group_name'] == '/aws/vendedlogs/nlb/my-nlb'
    assert results[0]['output_format'] == 'plain'


@patch('downloader.boto3.client')
def test_list_nlbs_with_cw_logging_skips_inactive(mock_boto_client):
    """Discovery skips inactive delivery sources."""
    client = MagicMock()
    mock_boto_client.return_value = client

    client.get_paginator.return_value.paginate.return_value = [{
        'deliverySources': [
            {
                'name': 'dead-source',
                'resourceArns': ['arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/net/dead-nlb/000'],
                'logType': 'NLB_ACCESS_LOGS',
                'status': 'INACTIVE',
            },
        ],
    }]

    results = list_nlbs_with_cw_logging('us-east-1')
    assert results == []


@patch('downloader.boto3.client')
def test_list_nlbs_with_cw_logging_skips_non_default_delimiter(mock_boto_client, mock_delivery_sources, mock_destination):
    """Discovery skips deliveries with non-default field delimiters."""
    client = MagicMock()
    mock_boto_client.return_value = client

    deliveries_with_tab = {
        'deliveries': [{
            'id': 'delivery123',
            'deliverySourceName': 'my-nlb-source',
            'deliveryDestinationArn': 'arn:aws:logs:us-east-1:123456789012:delivery-destination:my-dest',
            'deliveryDestinationType': 'CWL',
            'fieldDelimiter': '\t',
        }],
    }

    client.get_paginator.side_effect = lambda op: {
        'describe_delivery_sources': MagicMock(paginate=MagicMock(return_value=[mock_delivery_sources])),
        'describe_deliveries': MagicMock(paginate=MagicMock(return_value=[deliveries_with_tab])),
    }[op]

    results = list_nlbs_with_cw_logging('us-east-1')
    assert results == []


@patch('downloader.boto3.client')
def test_list_nlbs_with_cw_logging_access_denied_returns_empty(mock_boto_client):
    """Returns empty list on AccessDeniedException (graceful fallback)."""
    import botocore.exceptions
    client = MagicMock()
    mock_boto_client.return_value = client

    error_response = {'Error': {'Code': 'AccessDeniedException', 'Message': 'denied'}}
    client.get_paginator.side_effect = botocore.exceptions.ClientError(error_response, 'DescribeDeliverySources')

    results = list_nlbs_with_cw_logging('us-east-1')
    assert results == []


# --- Download tests ----------------------------------------------------------

@patch('downloader.boto3.client')
def test_download_logs_from_cloudwatch_plain(mock_boto_client, cw_lb_info, tmp_path, monkeypatch):
    """Downloads plain format entries and writes .log.gz file."""
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))

    client = MagicMock()
    mock_boto_client.return_value = client

    plain_line = 'tls 2.0 2026-06-18T13:10:44 net/my-nlb/abc123 listener1 192.0.2.4:1234 10.0.0.1:443 5005 4 0 0 - arn:aws:acm:us-east-1:123:cert/abc - ECDHE-RSA-AES128-GCM-SHA256 tlsv12 secp256r1 example.com - - - 2026-06-18T13:10:39'
    client.filter_log_events.return_value = {
        'events': [{'message': plain_line, 'timestamp': 1718712644000}],
    }

    log_dir = download_logs_from_cloudwatch(cw_lb_info, '2026-06-18T13:10:00', padding_minutes=5, region='us-east-1')

    files = os.listdir(log_dir)
    assert len(files) == 1
    assert files[0].endswith('.log.gz')

    with gzip.open(os.path.join(log_dir, files[0]), 'rt') as f:
        content = f.read().strip()
    assert content == plain_line


@patch('downloader.boto3.client')
def test_download_logs_from_cloudwatch_json_converts_to_plain(mock_boto_client, cw_lb_info, tmp_path, monkeypatch):
    """Downloads JSON format entries and converts to plain text."""
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))
    cw_lb_info['output_format'] = 'json'

    client = MagicMock()
    mock_boto_client.return_value = client

    json_entry = json.dumps({
        'type': 'tls', 'version': '2.0', 'time': '2026-06-18T13:10:44',
        'elb': 'net/my-nlb/abc123', 'listener': 'listener1',
        'client_port': '192.0.2.4:1234', 'destination_port': '10.0.0.1:443',
        'connection_time': '5005', 'tls_handshake_time': '4',
        'received_bytes': '0', 'sent_bytes': '0',
        'incoming_tls_alert': '-', 'chosen_cert_arn': 'arn:aws:acm:us-east-1:123:cert/abc',
        'chosen_cert_serial': '-', 'tls_cipher': 'ECDHE-RSA-AES128-GCM-SHA256',
        'tls_protocol_version': 'tlsv12', 'tls_keyexchange': 'secp256r1',
        'domain_name': 'example.com', 'alpn_fe_protocol': '-',
        'alpn_be_protocol': '-', 'alpn_client_preference_list': '-',
        'tls_connection_creation_time': '2026-06-18T13:10:39',
    })
    client.filter_log_events.return_value = {
        'events': [{'message': json_entry, 'timestamp': 1718712644000}],
    }

    log_dir = download_logs_from_cloudwatch(cw_lb_info, '2026-06-18T13:10:00', padding_minutes=5, region='us-east-1')

    files = os.listdir(log_dir)
    assert len(files) == 1

    with gzip.open(os.path.join(log_dir, files[0]), 'rt') as f:
        content = f.read().strip()

    fields = content.split(' ')
    assert fields[0] == 'tls'
    assert fields[2] == '2026-06-18T13:10:44'
    assert len(fields) == 22


@patch('downloader.boto3.client')
def test_download_logs_from_cloudwatch_empty_window(mock_boto_client, cw_lb_info, tmp_path, monkeypatch):
    """Returns empty directory when no events in time window."""
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))

    client = MagicMock()
    mock_boto_client.return_value = client
    client.filter_log_events.return_value = {'events': []}

    log_dir = download_logs_from_cloudwatch(cw_lb_info, '2026-06-18T13:10:00', padding_minutes=5, region='us-east-1')
    assert os.listdir(log_dir) == []


@patch('downloader.boto3.client')
def test_download_logs_from_cloudwatch_deleted_log_group(mock_boto_client, cw_lb_info, tmp_path, monkeypatch):
    """Raises AWSError when log group has been deleted."""
    import botocore.exceptions
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))

    client = MagicMock()
    mock_boto_client.return_value = client

    error_response = {'Error': {'Code': 'ResourceNotFoundException', 'Message': 'not found'}}
    client.filter_log_events.side_effect = botocore.exceptions.ClientError(error_response, 'FilterLogEvents')

    with pytest.raises(AWSError, match="Log group not found"):
        download_logs_from_cloudwatch(cw_lb_info, '2026-06-18T13:10:00', padding_minutes=5, region='us-east-1')


@patch('downloader.boto3.client')
def test_download_logs_from_cloudwatch_paginates(mock_boto_client, cw_lb_info, tmp_path, monkeypatch):
    """Paginates through multiple pages of results."""
    monkeypatch.setattr('downloader.tempfile.gettempdir', lambda: str(tmp_path))

    client = MagicMock()
    mock_boto_client.return_value = client

    line = 'tls 2.0 2026-06-18T13:10:44 net/my-nlb/abc123 l1 192.0.2.4:1234 10.0.0.1:443 5 4 0 0 - arn:cert - AES tlsv12 secp256r1 ex.com - - - 2026-06-18T13:10:39'
    client.filter_log_events.side_effect = [
        {'events': [{'message': line, 'timestamp': 1718712644000}], 'nextToken': 'page2'},
        {'events': [{'message': line, 'timestamp': 1718712645000}], 'nextToken': 'page3'},
        {'events': [{'message': line, 'timestamp': 1718712646000}]},
    ]

    log_dir = download_logs_from_cloudwatch(cw_lb_info, '2026-06-18T13:10:00', padding_minutes=5, region='us-east-1')

    with gzip.open(os.path.join(log_dir, os.listdir(log_dir)[0]), 'rt') as f:
        lines = f.read().strip().split('\n')
    assert len(lines) == 3
