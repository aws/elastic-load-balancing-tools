"""Shared parsing helpers common to all ALB log types.

This module centralises load balancer node IP resolution so that per-node report
breakdowns work for both log sources:

* S3 access logging names each file `..._<node-ip>_<hash>.log.gz`, so the node IP
  is recovered from the filename.
* CloudWatch / Firehose delivery writes a single file (e.g. `cloudwatch_logs_<ts>.log.gz`)
  with no per-node filename, but appends the delivering node's IP as the final field
  of every entry (the `ip_address` field, documented as field 34 for access logs).

The in-line field is preferred when present, with the filename used as a fallback.
"""

import ipaddress
import re

# Matches an S3 access/connection/health-check log filename ending in the node IP,
# e.g. `..._172.31.40.5_abcdef.log.gz` -> `172.31.40.5`.
_FILENAME_NODE_IP_RE = re.compile(r'_(\d+\.\d+\.\d+\.\d+)_[^_]+\.log\.gz$')

_MINUTE_RE = re.compile(r'^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}')  # ASCII digits only


def minute_key(ts):
    """Return 'YYYY-MM-DDTHH:MM' for a log timestamp, or None if it is malformed.

    Malformed lines are skipped, like lines with too few fields, so one bad
    line cannot stop an over-time report.
    """
    return ts[:16] if _MINUTE_RE.match(ts) else None


def is_ip(token):
    """Return True if token is a valid IPv4 or IPv6 address, else False."""
    if not token:
        return False
    try:
        ipaddress.ip_address(token)
        return True
    except ValueError:
        return False


def normalize_ip_input(value):
    """Return a user-supplied client IP canonicalised to match the log value.

    Users type client IPs in many shapes, but AWS logs store the client address
    in compressed lowercase form (confirmed from real logs; illustrative
    example `2001:db8::6da:85d:8bfe:aa6f`), and report modules recover it with
    `rsplit(':', 1)[0]`. This maps the common input shapes onto that canonical
    form so they compare equal:

    * surrounding whitespace is stripped;
    * `[addr]` or `[addr]:port` (bracketed IPv6, optionally with a port) -> `addr`;
    * `a.b.c.d:port` (IPv4 with a port) -> `a.b.c.d`;
    * a parseable address is returned in its `.compressed` (lowercase, canonical) form,
      except IPv4-mapped IPv6, which is returned as `::ffff:a.b.c.d`.

    Non-IP input is returned stripped but otherwise unchanged, preserving the
    existing behaviour for anything that is not an address.
    """
    stripped = value.strip()
    addr = stripped
    if stripped.startswith('[') and ']' in stripped:
        # Bracketed IPv6: `[addr]` or `[addr]:port`. Take what is inside the [].
        addr = stripped[1:stripped.index(']')]
    elif stripped.count(':') == 1:
        # Exactly one colon is IPv4 with a port (a.b.c.d:port); strip the port.
        # A bare IPv6 address always has two or more colons, so this never
        # truncates one. We deliberately do NOT try to strip a port from a bare
        # IPv6 value like `2001:db8::1:443`: it is ambiguous, so we treat the
        # whole thing as an address.
        addr = stripped.rsplit(':', 1)[0]
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return stripped
    if ip.version == 6 and ip.ipv4_mapped:
        # IPv4-mapped IPv6: `.compressed` renders the embedded IPv4 as hex on some
        # Python versions (`::ffff:102:304` on 3.12), which would never match a log
        # value. Pin the RFC 5952 recommended dotted form so the result is stable.
        return f'::ffff:{ip.ipv4_mapped}'
    return ip.compressed


def node_ip_from_filename(filename):
    """Return the LB node IP embedded in an S3 log filename, or None if absent."""
    m = _FILENAME_NODE_IP_RE.search(filename)
    return m.group(1) if m else None


def node_ip_from_line(line):
    """Return the in-line LB node IP for a single log line, or None if absent.

    CloudWatch/Firehose delivery appends the delivering node's `ip_address` field as the
    final token of every entry (documented as field 34 for access logs). This returns
    that trailing token when it is a valid IP, else None.

    Detecting the in-line node IP as the last whitespace-delimited token is reliable
    because none of the three ALB log types has a documented trailing field that is an
    IP address (access logs end with request_transform_status, connection logs with
    tls_keyexchange, and health-check logs with reason_code). A bare trailing IP
    therefore unambiguously means the in-line node IP is present.

    Note: if AWS ever appends further fields AFTER ip_address, this last-token detection
    degrades gracefully (returns None) and should be revisited.
    """
    last = line.rstrip().rsplit(' ', 1)[-1] if line else ''
    return last if is_ip(last) else None


def get_node_ip(line, filename):
    """Resolve the LB node IP for a single log line.

    Prefers the in-line `ip_address` field that CloudWatch/Firehose delivery appends
    as the final token of every entry (documented as field 34 for access logs), and
    falls back to the node IP encoded in the S3 filename, or 'unknown' if neither is
    available.
    """
    return node_ip_from_line(line) or node_ip_from_filename(filename) or 'unknown'
