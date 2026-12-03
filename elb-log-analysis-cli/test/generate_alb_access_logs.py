#!/usr/bin/env python3
"""Generate fictitious ALB access log files for testing.

Produces gzip-compressed .log.gz files matching the ALB access log format
documented at:
https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-access-logs.html

Usage:
    python3 tools/generate_alb_logs.py <output_dir> [--requests N] [--files N]
"""

import argparse
import gzip
import os
import random
from datetime import datetime, timedelta, timezone

# --- Configuration -----------------------------------------------------------

CLIENT_IPS = [
    "192.168.1.10", "192.168.1.11", "10.0.0.50", "10.0.0.51",
    "172.16.0.100", "203.0.113.5", "203.0.113.6", "198.51.100.22",
    "198.51.100.23", "192.0.2.1",
]

# IPv6 client pool, built the same way (same size) as the IPv4 CLIENT_IPS pool
# above so the top-talker skew is preserved within each address family. Uses the
# RFC 3849 IPv6 documentation prefix 2001:db8:abcd::N for clients.
CLIENT_IPS_V6 = [
    "2001:db8:abcd::10", "2001:db8:abcd::11", "2001:db8:abcd::12",
    "2001:db8:abcd::13", "2001:db8:abcd::14", "2001:db8:abcd::15",
    "2001:db8:abcd::16", "2001:db8:abcd::17", "2001:db8:abcd::18",
    "2001:db8:abcd::19",
]

TARGET_GROUPS = [
    {
        "arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/web/73e2d6bc24d8a067",
        "targets": ["10.0.1.10", "10.0.1.11", "10.0.1.12"],
        # IPv6 targets built the same way, using the 2001:db8:cafe:<tg>::N prefix.
        "targets_v6": ["2001:db8:cafe:1::10", "2001:db8:cafe:1::11", "2001:db8:cafe:1::12"],
    },
    {
        "arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/api/a1b2c3d4e5f6g7h8",
        "targets": ["10.0.2.10", "10.0.2.11"],
        "targets_v6": ["2001:db8:cafe:2::10", "2001:db8:cafe:2::11"],
    },
]


def _pick_ip(ipv4_pool, ipv6_pool, ipv6_ratio):
    """Pick from the IPv6 pool with probability ipv6_ratio, else the IPv4 pool.

    Selection within the chosen pool is uniform, matching how IPv4 addresses were
    always chosen, so the existing top-talker skew is preserved per address family.
    """
    # Short-circuit the default (ratio <= 0) path so the RNG sequence stays identical to the original IPv4-only generator.
    if ipv6_ratio <= 0:
        return random.choice(ipv4_pool)
    pool = ipv6_pool if random.random() < ipv6_ratio else ipv4_pool
    return random.choice(pool)

ELB_NAME = "app/my-test-alb/50dc6c495c0c9188"

# Load balancer node IPs. Each generated file represents ONE ALB node, so the
# node IP embedded in the filename and the in-line ip_address (field 34) of every
# line in that file are the same value. Files are assigned round-robin across this
# small pool so only a handful of distinct node IPs appear (as a real internal ALB).
NODE_IPS = ["10.0.32.10", "10.0.33.11", "10.0.34.12"]

PATHS = [
    "/", "/api/users", "/api/orders", "/api/products", "/health",
    "/static/app.js", "/static/style.css", "/login", "/api/search?q=test",
]

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "curl/7.68.0",
    "python-requests/2.28.1",
    "Amazon CloudFront",
]

DOMAIN_NAMES = [
    "www.example.com", "api.example.com", "app.example.com",
    "static.example.com", "admin.example.com",
]

# type -> (weight, uses_tls, http_version_string)
REQUEST_TYPES = [
    ("https", 0.55, True, "HTTP/1.1"),
    ("h2", 0.20, True, "HTTP/2.0"),
    ("http", 0.15, False, "HTTP/1.1"),
    ("wss", 0.05, True, "HTTP/1.1"),
    ("ws", 0.05, False, "HTTP/1.1"),
]

CLASSIFICATION_REASONS = {
    "Acceptable": ["GetHeadZeroContentLength", "NonCompliantHeader", "NonCompliantVersion", "SpaceInUri"],
    "Ambiguous": ["AmbiguousUri", "BothTeClPresent", "DuplicateContentLength",
                  "SuspiciousHeader", "UndefinedContentLengthSemantics", "UndefinedTransferEncodingSemantics"],
    "Severe": ["BadContentLength", "BadHeader", "BadTransferEncoding", "BadUri",
               "BadMethod", "BadVersion", "MultipleContentLength", "MultipleTransferEncodingChunked",
               "SuspiciousTeClPresent"],
}

ERROR_REASONS_AUTH = [
    "AuthInvalidCookie", "AuthInvalidGrantError", "AuthInvalidIdToken",
    "AuthInvalidStateParam", "AuthTokenEpRequestFailed", "AuthTokenEpRequestTimeout",
]

ERROR_REASONS_WAF = [
    "WAFConnectionError", "WAFConnectionTimeout", "WAFResponseReadTimeout", "WAFServiceError",
]


def _weighted_type():
    """Return (type_name, uses_tls, http_version) with weighted distribution."""
    r = random.random()
    cumulative = 0.0
    for name, weight, tls, http_ver in REQUEST_TYPES:
        cumulative += weight
        if r < cumulative:
            return name, tls, http_ver
    return REQUEST_TYPES[0][0], REQUEST_TYPES[0][2], REQUEST_TYPES[0][3]


def _weighted_status(req_type):
    """Return (elb_status, target_status) with realistic distribution."""
    # WebSocket upgrades are mostly 101
    if req_type in ("ws", "wss"):
        r = random.random()
        if r < 0.90:
            return "101", "101"
        elif r < 0.95:
            return "502", "-"
        else:
            return "503", "-"

    r = random.random()
    if r < 0.80:
        return "200", "200"
    elif r < 0.85:
        return "301", "301"
    elif r < 0.88:
        return "404", "404"
    elif r < 0.90:
        return "403", "403"
    elif r < 0.91:
        return "502", "-"
    elif r < 0.915:
        return "503", "-"
    elif r < 0.92:
        return "504", "-"
    elif r < 0.925:
        return "460", "-"
    elif r < 0.93:
        return "400", "-"
    elif r < 0.935:
        return "401", "-"
    elif r < 0.94:
        return "403", "-"
    elif r < 0.945:
        return "405", "-"
    elif r < 0.95:
        return "408", "-"
    elif r < 0.955:
        return "413", "-"
    elif r < 0.96:
        return "414", "-"
    elif r < 0.963:
        return "463", "-"
    elif r < 0.966:
        return "464", "-"
    elif r < 0.969:
        return "500", "-"
    elif r < 0.972:
        return "501", "-"
    elif r < 0.975:
        return "505", "-"
    elif r < 0.978:
        return "507", "-"
    elif r < 0.981:
        return "561", "-"
    elif r < 0.985:
        return "502", "502"
    elif r < 0.989:
        return "503", "503"
    elif r < 0.993:
        return "504", "504"
    elif r < 0.996:
        return "500", "500"
    else:
        return "400", "400"


def _latency():
    """Return (request_processing, target_processing, response_processing) in seconds."""
    req = random.uniform(0.0001, 0.005)
    target = random.expovariate(1 / 0.05)  # mean 50ms
    resp = random.uniform(0.00001, 0.002)
    return f"{req:.6f}", f"{target:.6f}", f"{resp:.6f}"


def _action_and_fields(elb_status, target_status):
    """Return (actions_executed, redirect_url, error_reason) based on response scenario."""
    # WAF block
    if elb_status == "403" and target_status == "-":
        if random.random() < 0.1:
            return '"waf"', '"-"', f'"{random.choice(ERROR_REASONS_WAF)}"'
        return '"waf"', '"-"', '"-"'

    # Auth failure (401/561 from ALB)
    if elb_status in ("401", "561") and target_status == "-":
        return '"authenticate"', '"-"', f'"{random.choice(ERROR_REASONS_AUTH)}"'

    # Redirect action (~3% of successful responses)
    if elb_status == "301" and target_status == "301" and random.random() < 0.3:
        return '"redirect"', '"https://www.example.com/new-path"', '"-"'

    # Fixed response (~1% chance on 200s)
    if elb_status == "200" and random.random() < 0.01:
        return '"fixed-response"', '"-"', '"-"'

    # Authenticate + forward (~10% of successful forwards)
    if target_status not in ("-",) and random.random() < 0.10:
        return '"authenticate,forward"', '"-"', '"-"'

    return '"forward"', '"-"', '"-"'


def _classification():
    """Return (classification, classification_reason) - populated ~3% of the time."""
    if random.random() > 0.03:
        return '"-"', '"-"'
    classification = random.choices(
        ["Acceptable", "Ambiguous", "Severe"], weights=[60, 30, 10]
    )[0]
    reason = random.choice(CLASSIFICATION_REASONS[classification])
    return f'"{classification}"', f'"{reason}"'


def generate_log_line(timestamp, conn_trace_id, node_ip, ipv6_ratio=0.0):
    """Generate a single ALB access log line."""
    req_type, uses_tls, http_ver = _weighted_type()
    client_ip = _pick_ip(CLIENT_IPS, CLIENT_IPS_V6, ipv6_ratio)
    client_port = random.randint(1024, 65535)
    tg = random.choice(TARGET_GROUPS)
    target_ip = _pick_ip(tg["targets"], tg["targets_v6"], ipv6_ratio)
    target_port = 80
    tg_arn = tg["arn"]
    elb_status, target_status = _weighted_status(req_type)
    received = random.randint(0, 5000)
    sent = random.randint(50, 50000)
    path = random.choice(PATHS)
    method = random.choices(["GET", "POST", "PUT", "DELETE"], weights=[80, 10, 5, 5])[0]
    user_agent = random.choice(USER_AGENTS)
    domain = random.choice(DOMAIN_NAMES)
    ts_iso = timestamp.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    trace_id = f"Root=1-{random.randint(10000000,99999999):08x}-{random.randbytes(12).hex()}"

    # Protocol and port for request line
    scheme = "https" if uses_tls else "http"
    port = 443 if uses_tls else 80

    # TLS fields
    ssl_cipher = "ECDHE-RSA-AES128-GCM-SHA256" if uses_tls else "-"
    ssl_protocol = "TLSv1.2" if uses_tls else "-"
    cert_arn = (
        '"arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012"'
        if uses_tls else '"-"'
    )

    # Matched rule priority: 0 = default, 1-5 = custom rules
    matched_rule = random.choices([0, 1, 2, 3, 4, 5], weights=[40, 25, 15, 10, 5, 5])[0]

    # Actions, redirect_url, error_reason
    actions_executed, redirect_url, error_reason = _action_and_fields(elb_status, target_status)

    # Classification
    classification, classification_reason = _classification()

    # When ALB generates the response (target_status = -), target was not reached
    if target_status == "-":
        target_field = "-"
        req_time = "-1"
        tgt_time = "-1"
        resp_time = "-1"
        target_port_list = '"-"'
        target_status_list = '"-"'
    else:
        # AWS writes endpoints bare as ip:port with the port after the last colon
        # and no brackets, so an IPv6 target renders like 2001:db8:cafe:1::10:80,
        # matching the Athena regexes the parser relies on.
        target_field = f"{target_ip}:{target_port}"
        req_time, tgt_time, resp_time = _latency()
        target_port_list = f'"{target_ip}:{target_port}"'
        target_status_list = f'"{target_status}"'

    # request_creation_time (field 22) is when the LB received the request; 'time'
    # (field 2) is when the response was generated, so creation precedes it by the
    # processing time consumed (dispatched requests only; sentinels are -1). When all
    # three processing times are the -1 sentinel, proc_total is 0, so fall back to a
    # small nominal offset (1-50ms) to keep creation strictly before time.
    proc_total = sum(float(t) for t in (req_time, tgt_time, resp_time) if t != "-1")
    if proc_total <= 0:
        proc_total = random.uniform(0.001, 0.05)
    creation_iso = (timestamp - timedelta(seconds=proc_total)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    fields = [
        req_type,                                         # type
        ts_iso,                                           # time
        ELB_NAME,                                         # elb
        f"{client_ip}:{client_port}",                     # client:port
        target_field,                                     # target:port
        req_time,                                         # request_processing_time
        tgt_time,                                         # target_processing_time
        resp_time,                                        # response_processing_time
        elb_status,                                       # elb_status_code
        target_status,                                    # target_status_code
        str(received),                                    # received_bytes
        str(sent),                                        # sent_bytes
        f'"{method} {scheme}://{domain}:{port}{path} {http_ver}"',  # request
        f'"{user_agent}"',                                # user_agent
        ssl_cipher,                                       # ssl_cipher
        ssl_protocol,                                     # ssl_protocol
        tg_arn,                                           # target_group_arn
        f'"{trace_id}"',                                  # trace_id
        f'"{domain}"',                                    # domain_name
        cert_arn,                                         # chosen_cert_arn
        str(matched_rule),                                # matched_rule_priority
        creation_iso,                                     # request_creation_time
        actions_executed,                                 # actions_executed
        redirect_url,                                     # redirect_url
        error_reason,                                     # error_reason
        target_port_list,                                 # target:port_list
        target_status_list,                               # target_status_code_list
        classification,                                   # classification
        classification_reason,                            # classification_reason
        conn_trace_id,                                    # conn_trace_id
        '"-"',                                            # transformed_host
        '"-"',                                            # transformed_uri
        '"-"',                                            # request_transform_status
        node_ip,                                          # ip_address (LB node IP)
    ]
    return " ".join(fields)


def generate_logs(output_dir, num_requests=1000, num_files=3, ipv6_ratio=0.0):
    """Generate ALB log files in the output directory."""
    os.makedirs(output_dir, exist_ok=True)

    base_time = datetime(2024, 3, 15, 14, 30, 0, tzinfo=timezone.utc)
    requests_per_file = num_requests // num_files

    # Pre-generate conn_trace_ids: each client IP gets 1-3 connection IDs
    # to simulate connection reuse (multiple requests per connection). Covers both
    # address families so IPv6 clients selected below always have an entry.
    conn_trace_map = {}
    for ip in CLIENT_IPS + CLIENT_IPS_V6:
        num_conns = random.randint(1, 3)
        conn_trace_map[ip] = [
            f"TID_{random.randbytes(8).hex()}" for _ in range(num_conns)
        ]

    for i in range(num_files):
        file_end_time = base_time + timedelta(minutes=5 * (i + 1))
        node_ip = NODE_IPS[i % len(NODE_IPS)]
        # LB node IPs in the filename stay IPv4: modules/parser_common.py's filename
        # regex only recognises IPv4 node IPs.
        filename = (
            f"123456789012_elasticloadbalancing_us-east-1_"
            f"app.my-test-alb.50dc6c495c0c9188_"
            f"{file_end_time.strftime('%Y%m%dT%H%MZ')}_"
            f"{node_ip}_"
            f"{random.randbytes(4).hex()}.log.gz"
        )
        filepath = os.path.join(output_dir, filename)

        with gzip.open(filepath, "wt") as f:
            for j in range(requests_per_file):
                offset = timedelta(seconds=random.uniform(0, 300))
                ts = file_end_time - timedelta(minutes=5) + offset
                client_ip = _pick_ip(CLIENT_IPS, CLIENT_IPS_V6, ipv6_ratio)
                conn_trace_id = random.choice(conn_trace_map[client_ip])
                f.write(generate_log_line(ts, conn_trace_id, node_ip, ipv6_ratio) + "\n")

        print(f"  Created: {filename} ({requests_per_file} entries)")

    print(f"\nGenerated {num_requests} log entries across {num_files} files in: {output_dir}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate fictitious ALB access logs for testing")
    parser.add_argument("output_dir", help="Directory to write .log.gz files to")
    parser.add_argument("--requests", type=int, default=1000, help="Total number of log entries (default: 1000)")
    parser.add_argument("--files", type=int, default=3, help="Number of .log.gz files to create (default: 3)")
    parser.add_argument(
        "--ipv6-ratio", type=float, default=0.0,
        help="Fraction (0.0-1.0) of clients and targets that use IPv6 addresses (default: 0.0)",
    )
    args = parser.parse_args()

    if not 0.0 <= args.ipv6_ratio <= 1.0:
        parser.error("--ipv6-ratio must be between 0.0 and 1.0")

    generate_logs(args.output_dir, args.requests, args.files, ipv6_ratio=args.ipv6_ratio)
