"""Shared parser for ALB connection log entries.

ALB connection logs are space-delimited but contain a quoted field (leaf_client_cert_subject)
that includes spaces. This module provides a proper parser that handles quoted fields correctly.

Forward-compatibility: AWS may append new fields to the end of log entries at any time.
This parser uses a minimum field count check (not exact), so new trailing fields will not
break parsing. Report modules must access fields by positional index only and never assume
a fixed total field count.

Field positions per AWS documentation:
https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-connection-logs.html

 0: timestamp
 1: client_ip
 2: client_port
 3: listener_port
 4: tls_protocol
 5: tls_cipher
 6: tls_handshake_latency
 7: "leaf_client_cert_subject" (quoted)
 8: leaf_client_cert_validity
 9: leaf_client_cert_serial_number
10: tls_verify_status
11: conn_trace_id
12: tls_keyexchange
13: elb (the load balancer resource ID)
14: ip_address (the IP of the load balancer node that handled the request)

Fields 13 (`elb`) and 14 (`ip_address`) are part of the standard connection-log record
(15 fields total per the AWS Syntax table) and are identical regardless of whether the
log is delivered to S3 or to CloudWatch Logs - the destination does not change the field
set. Older example entries in the AWS docs predate the three trailing fields
(tls_keyexchange, elb, ip_address), so real records may be shorter; parse_line therefore
uses a minimum field-count check and positional-from-start indexing, ignoring any trailing
fields it does not need. Node-IP resolution is handled separately by get_node_ip
(re-exported below), which reads the node IP as the final token.
"""

import re

from modules.parser_common import get_node_ip, is_ip, minute_key, node_ip_from_filename, node_ip_from_line  # re-exported for report modules

_FIELD_RE = re.compile(r'"[^"]*"|\S+')


def parse_line(line):
    """Parse a single ALB connection log line into fields.

    Returns a list of field values with quotes stripped from quoted fields.
    Returns None if the line cannot be parsed.
    """
    fields = _FIELD_RE.findall(line)
    if len(fields) < 11:
        return None
    return [f.strip('"') if f.startswith('"') else f for f in fields]
