"""Shared parser for ALB health check log entries.

ALB health check logs are space-delimited with no quoted fields currently.
This parser exists for future-proofing in case AWS adds quoted fields with spaces.

Forward-compatibility: AWS may append new fields to the end of log entries at any time.
This parser uses a minimum field count check (not exact), so new trailing fields will not
break parsing. Report modules must access fields by positional index only and never assume
a fixed total field count.

Field positions per AWS documentation:
https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-health-check-logs.html

 0: type (http, https, h2, grpc, lambda)
 1: time (ISO 8601)
 2: latency (seconds)
 3: target_addr (IP:port or Lambda ARN)
 4: target_group_id (target group name)
 5: status (PASS or FAIL)
 6: status_code (HTTP status code)
 7: reason_code (- or error code)

CloudWatch/Firehose delivery appends the delivering LB node's IP as the final token of
each entry. parse_line intentionally ignores it as a trailing extra per the
forward-compatibility rules; node-IP resolution is handled separately by get_node_ip
(re-exported below).
"""

import re

from modules.parser_common import get_node_ip, is_ip, minute_key, node_ip_from_filename, node_ip_from_line  # re-exported for report modules

_FIELD_RE = re.compile(r'"[^"]*"|\S+')


def parse_line(line):
    """Parse a single ALB health check log line into fields.

    Returns a list of field values with quotes stripped from quoted fields.
    Returns None if the line cannot be parsed.
    """
    fields = _FIELD_RE.findall(line)
    if len(fields) < 8:
        return None
    return [f.strip('"') if f.startswith('"') else f for f in fields]
