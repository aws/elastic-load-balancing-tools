"""Tests for the shared node-IP resolution helpers in modules/parser_common.py."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


from modules.parser_common import is_ip, node_ip_from_filename, node_ip_from_line, get_node_ip, normalize_ip_input


# CloudWatch/Firehose delivery appends the delivering node's IP as the final token.
# These sample lines mirror the three ALB log types, each ending in a bare node IP.
_CW_ACCESS_LINE = (
    'http 2024-03-15T14:55:00.123456Z app/my-alb/abc123 192.168.1.1:12345 10.0.0.1:80 '
    '0.001 0.010 0.000 200 200 100 512 "GET http://example.com:80/ HTTP/1.1" '
    '"curl/7.68.0" - - arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg/abc '
    '"Root=1-abc-def" "-" "-" 0 2024-03-15T14:55:00.122456Z "forward" "-" "-" '
    '"10.0.0.1:80" "200" "-" "-" conntrace123 "-" "-" "-" 10.0.0.5\n'
)
_CW_CONNECTION_LINE = (
    '2024-03-15T14:55:00.123456Z 192.168.1.1 12345 443 TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256 '
    '0.05 "CN=client" 2024-03-15 0123456789 Success conntrace123 kx-group 10.0.0.7\n'
)
_CW_HEALTH_LINE = (
    'https 2024-03-15T14:55:00.123456Z 0.002 172.31.40.5:80 my-tg FAIL 503 TargetError 10.0.0.9\n'
)

# S3-style access line: ends with a quoted field, node IP only in the filename.
_S3_ACCESS_LINE = (
    'http 2024-03-15T14:55:00.123456Z app/my-alb/abc123 192.168.1.1:12345 10.0.0.1:80 '
    '0.001 0.010 0.000 200 200 100 512 "GET http://example.com:80/ HTTP/1.1" '
    '"curl/7.68.0" - - arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg/abc '
    '"Root=1-abc-def" "-" "-" 0 2024-03-15T14:55:00.122456Z "forward" "-" "-" '
    '"10.0.0.1:80" "200" "-" "-"\n'
)
_S3_FILENAME = 'alb-access-logs_app.my-alb.abc123_20240315T1500Z_172.31.99.9_abcdef1234.log.gz'
_CW_FILENAME = 'cloudwatch_logs_20240315T1455Z.log.gz'


class TestGetNodeIP:
    def test_cloudwatch_access_line_returns_inline_ip(self):
        assert get_node_ip(_CW_ACCESS_LINE, _CW_FILENAME) == '10.0.0.5'

    def test_cloudwatch_connection_line_returns_inline_ip(self):
        assert get_node_ip(_CW_CONNECTION_LINE, _CW_FILENAME) == '10.0.0.7'

    def test_cloudwatch_health_line_returns_inline_ip(self):
        assert get_node_ip(_CW_HEALTH_LINE, _CW_FILENAME) == '10.0.0.9'

    def test_s3_line_falls_back_to_filename_ip(self):
        # No trailing in-line IP, so the node IP comes from the S3 filename.
        assert get_node_ip(_S3_ACCESS_LINE, _S3_FILENAME) == '172.31.99.9'

    def test_neither_present_returns_unknown(self):
        assert get_node_ip(_S3_ACCESS_LINE, _CW_FILENAME) == 'unknown'

    def test_ipv6_trailing_token_returned(self):
        line = 'https 2024-03-15T14:55:00Z 0.002 target:80 tg PASS 200 - 2001:db8::1\n'
        assert get_node_ip(line, _CW_FILENAME) == '2001:db8::1'

    def test_empty_line_returns_unknown(self):
        assert get_node_ip('', _CW_FILENAME) == 'unknown'

    def test_inline_ip_preferred_over_filename(self):
        # When both are present the in-line node IP wins.
        assert get_node_ip(_CW_ACCESS_LINE, _S3_FILENAME) == '10.0.0.5'

    def test_trailing_dash_placeholder_falls_back_to_filename_ip(self):
        # A trailing '-' placeholder is not a valid IP, so resolution falls back to
        # the node IP embedded in the S3 filename.
        line = (
            'https 2024-03-15T14:55:00Z 0.002 target:80 tg PASS 200 - '
            '2024-03-15T14:55:00Z -\n'
        )
        assert get_node_ip(line, _S3_FILENAME) == '172.31.99.9'


class TestIsIP:
    def test_valid_ipv4(self):
        assert is_ip('10.0.0.5') is True

    def test_valid_ipv6(self):
        assert is_ip('2001:db8::1') is True

    def test_dash(self):
        assert is_ip('-') is False

    def test_empty(self):
        assert is_ip('') is False

    def test_arn_like_token(self):
        assert is_ip('app/elb-lo/..') is False


class TestNodeIPFromFilename:
    def test_real_s3_filename(self):
        assert node_ip_from_filename(_S3_FILENAME) == '172.31.99.9'

    def test_cloudwatch_filename_returns_none(self):
        assert node_ip_from_filename(_CW_FILENAME) is None


class TestNodeIPFromLine:
    def test_valid_ip_last_token_returned(self):
        # CloudWatch delivery appends the node IP as the final token.
        assert node_ip_from_line(_CW_ACCESS_LINE) == '10.0.0.5'

    def test_non_ip_last_token_returns_none(self):
        # S3 access lines end with a quoted field, not an IP.
        assert node_ip_from_line(_S3_ACCESS_LINE) is None

    def test_empty_line_returns_none(self):
        assert node_ip_from_line('') is None


class TestNormalizeIPInput:
    """normalize_ip_input canonicalises user-typed client IPs onto the compressed
    lowercase form AWS logs store, while leaving non-IP input untouched."""

    def test_bracketed_ipv6(self):
        assert normalize_ip_input('[2001:db8::1]') == '2001:db8::1'

    def test_bracketed_ipv6_with_port(self):
        assert normalize_ip_input('[2001:db8::1]:443') == '2001:db8::1'

    def test_uppercase_ipv6_lowercased(self):
        assert normalize_ip_input('2001:DB8::1') == '2001:db8::1'

    def test_expanded_leading_zero_ipv6_compressed(self):
        assert normalize_ip_input('2001:0db8:0000::1') == '2001:db8::1'

    def test_surrounding_whitespace_stripped(self):
        assert normalize_ip_input(' 2001:DB8::1 ') == '2001:db8::1'

    def test_ipv4_unchanged(self):
        assert normalize_ip_input('192.168.1.10') == '192.168.1.10'

    def test_ipv4_with_port_stripped(self):
        assert normalize_ip_input('192.168.1.10:443') == '192.168.1.10'

    def test_bare_ipv6_with_apparent_port_treated_as_address(self):
        # A bare IPv6 with a trailing group that looks like a port is ambiguous,
        # so it is treated as an address (still valid IPv6) rather than truncated.
        assert normalize_ip_input('2001:db8::1:443') == '2001:db8::1:443'

    def test_non_ip_garbage_returned_stripped_unchanged(self):
        assert normalize_ip_input('  not-an-ip  ') == 'not-an-ip'

    def test_empty_input_returns_empty(self):
        assert normalize_ip_input('') == ''

    def test_bracketed_loopback(self):
        assert normalize_ip_input('[::1]') == '::1'

    def test_ipv4_with_empty_port_stripped(self):
        assert normalize_ip_input('192.0.2.4:') == '192.0.2.4'

    def test_ipv4_mapped_uses_dotted_form(self):
        # Pinned so the result does not depend on the Python version's ipaddress output.
        assert normalize_ip_input('::ffff:192.0.2.4') == '::ffff:192.0.2.4'

    def test_ipv4_mapped_hex_and_bracketed_forms_match_dotted(self):
        assert normalize_ip_input('::FFFF:C000:0204') == '::ffff:192.0.2.4'
        assert normalize_ip_input('[::ffff:192.0.2.4]:443') == '::ffff:192.0.2.4'

    def test_unclosed_bracket_returned_unchanged(self):
        assert normalize_ip_input('[bad') == '[bad'

    def test_zone_id_preserved(self):
        assert normalize_ip_input('[fe80::1%eth0]:443') == 'fe80::1%eth0'
