"""Shared parser for NLB access log entries.

NLB access logs are space-delimited. Currently no fields contain spaces within
quotes, so simple split(' ') works for all 22 fields. This parser exists as a
future-proof utility in case the ELB team adds new quoted fields with spaces.

Forward-compatibility: AWS may append new fields to the end of log entries at any time.
This parser uses a minimum field count check (not exact), so new trailing fields will not
break parsing. Report modules must access fields by positional index only and never assume
a fixed total field count.

Field positions per AWS documentation:
https://docs.aws.amazon.com/elasticloadbalancing/latest/network/load-balancer-access-logs.html

 0: type
 1: version
 2: time
 3: elb
 4: listener
 5: client:port
 6: destination:port
 7: connection_time (ms)
 8: tls_handshake_time (ms)
 9: received_bytes
10: sent_bytes
11: incoming_tls_alert
12: chosen_cert_arn
13: chosen_cert_serial (reserved, always -)
14: tls_cipher
15: tls_protocol_version
16: tls_keyexchange
17: domain_name
18: alpn_fe_protocol
19: alpn_be_protocol
20: alpn_client_preference_list
21: tls_connection_creation_time
"""

import re

# Matches either a quoted string (including spaces inside) or a non-space token
_FIELD_RE = re.compile(r'"[^"]*"|\S+')


def parse_line(line):
    """Parse a single NLB access log line into fields.

    Returns a list of field values with quotes stripped from quoted fields.
    Returns None if the line cannot be parsed.
    """
    fields = _FIELD_RE.findall(line)
    if len(fields) < 22:
        return None
    return [f.strip('"') if f.startswith('"') else f for f in fields]
