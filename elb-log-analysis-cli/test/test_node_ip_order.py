"""Both node IP lookup orders used by the report modules must agree.

Most report modules resolve the load balancer node IP filename-first
(`node_ip_from_filename(...) or node_ip_from_line(...)`), while the Time Range
reports use the shared `get_node_ip()`, which checks the line first. They give
the same answer because S3 log lines never end with an IP (the node IP is in
the S3 file name) and CloudWatch-delivered files have no IP in their name (the
node IP is the last token of each line). If AWS ever changes a log format so
these assumptions break, this test fails and the two orders need reconciling.
"""

import pytest

from modules.parser_common import get_node_ip, node_ip_from_filename, node_ip_from_line
from test_alb_access_logs import _make_alb_entry
from test_alb_connection_logs import _make_conn_entry
from test_alb_health_check_logs import _make_hc_entry

NODE_IP = '10.0.0.7'
LB_ID = 'app.my-alb.50dc6c495c0c9188'
S3_NAMES = {
    'access': f'123456789012_elasticloadbalancing_eu-west-1_{LB_ID}_20261019T1100Z_{NODE_IP}_abc.log.gz',
    'connection': f'conn_log_123456789012_elasticloadbalancing_eu-west-1_{LB_ID}_20261019T1100Z_{NODE_IP}_abc.log.gz',
    'health_check': f'health_check_log_123456789012_elasticloadbalancing_eu-west-1_{LB_ID}_20261019T1100Z_{NODE_IP}_abc.log.gz',
}
CLOUDWATCH_NAME = 'cloudwatch_logs_20261019T1100Z.log.gz'
LINES = {
    'access': _make_alb_entry(),
    'connection': _make_conn_entry(),
    'health_check': _make_hc_entry(),
}


def _filename_first(line, filename):
    """The order written out in most report modules."""
    return node_ip_from_filename(filename) or node_ip_from_line(line) or 'unknown'


@pytest.mark.parametrize('log_type', sorted(LINES))
def test_s3_line_has_no_trailing_ip(log_type):
    # The assumption behind get_node_ip(): S3 log lines never end with an IP.
    assert node_ip_from_line(LINES[log_type]) is None


@pytest.mark.parametrize('log_type', sorted(LINES))
def test_orders_agree_for_s3(log_type):
    line, filename = LINES[log_type], S3_NAMES[log_type]
    assert _filename_first(line, filename) == get_node_ip(line, filename) == NODE_IP


@pytest.mark.parametrize('log_type', sorted(LINES))
def test_orders_agree_for_cloudwatch(log_type):
    # CloudWatch delivery appends the node IP as the last token of each line.
    line = f'{LINES[log_type]} {NODE_IP}'
    assert node_ip_from_filename(CLOUDWATCH_NAME) is None
    assert _filename_first(line, CLOUDWATCH_NAME) == get_node_ip(line, CLOUDWATCH_NAME) == NODE_IP
