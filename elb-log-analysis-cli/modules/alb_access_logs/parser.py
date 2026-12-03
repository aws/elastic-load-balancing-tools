"""Shared parser for ALB access log entries.

ALB access logs are space-delimited but contain quoted fields (request_line, user_agent,
trace_id, etc.) that include spaces. This module provides a proper parser that handles
quoted fields correctly.

Forward-compatibility: AWS may append new fields to the end of log entries at any time.
This parser uses a minimum field count check (not exact), so new trailing fields will not
break parsing. Report modules must access fields by positional index only and never assume
a fixed total field count.

Field positions per AWS documentation:
https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-access-logs.html

 0: type
 1: time
 2: elb
 3: client:port
 4: target:port
 5: request_processing_time
 6: target_processing_time
 7: response_processing_time
 8: elb_status_code
 9: target_status_code
10: received_bytes
11: sent_bytes
12: "request" (quoted)
13: "user_agent" (quoted)
14: ssl_cipher
15: ssl_protocol
16: target_group_arn
17: "trace_id" (quoted)
18: "domain_name" (quoted)
19: "chosen_cert_arn" (quoted)
20: matched_rule_priority
21: request_creation_time
22: "actions_executed" (quoted)
23: "redirect_url" (quoted)
24: "error_reason" (quoted)
25: "target:port_list" (quoted)
26: "target_status_code_list" (quoted)
27: "classification" (quoted)
28: "classification_reason" (quoted)
29: conn_trace_id
30: "transformed_host" (quoted)
31: "transformed_uri" (quoted)
32: "request_transform_status" (quoted)

CloudWatch/Firehose delivery appends an extra trailing field, ip_address (documented
field 34), holding the delivering LB node's IP. parse_line intentionally ignores it as
a trailing extra per the forward-compatibility rules; node-IP resolution is handled
separately by get_node_ip (re-exported below).
"""

import re

from modules.parser_common import get_node_ip, is_ip, minute_key, node_ip_from_filename, node_ip_from_line, normalize_ip_input  # re-exported for report modules

# Matches either a quoted string (including spaces inside) or a non-space token
_FIELD_RE = re.compile(r'"[^"]*"|\S+')


def parse_line(line):
    """Parse a single ALB access log line into fields.

    Returns a list of field values with quotes stripped from quoted fields.
    Returns None if the line cannot be parsed.
    """
    fields = _FIELD_RE.findall(line)
    if len(fields) < 22:
        return None
    # Strip quotes from quoted fields
    return [f.strip('"') if f.startswith('"') else f for f in fields]
