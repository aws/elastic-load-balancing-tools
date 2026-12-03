"""Shared parser for CLB access log entries.

CLB access logs are space-delimited but contain quoted fields (request, user_agent)
that include spaces. This module provides a proper parser that handles quoted fields
correctly.

Forward-compatibility: AWS may append new fields to the end of log entries at any time.
This parser uses a minimum field count check (not exact), so new trailing fields will not
break parsing. Report modules must access fields by positional index only and never assume
a fixed total field count.

Field positions per AWS documentation:
https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/access-log-collection.html

 0: timestamp
 1: elb
 2: client:port
 3: backend:port
 4: request_processing_time
 5: backend_processing_time
 6: response_processing_time
 7: elb_status_code
 8: backend_status_code
 9: received_bytes
10: sent_bytes
11: "request" (quoted, e.g. "GET https://example.com:443/path HTTP/1.1")
12: "user_agent" (quoted)
13: ssl_cipher
14: ssl_protocol
"""

import re

# Matches either a quoted string (including spaces inside) or a non-space token
_FIELD_RE = re.compile(r'"[^"]*"|\S+')


def parse_line(line):
    """Parse a single CLB access log line into fields.

    Returns a list of field values with quotes stripped from quoted fields.
    Returns None if the line cannot be parsed.
    """
    fields = _FIELD_RE.findall(line)
    if len(fields) < 12:
        return None
    return [f.strip('"') if f.startswith('"') else f for f in fields]
