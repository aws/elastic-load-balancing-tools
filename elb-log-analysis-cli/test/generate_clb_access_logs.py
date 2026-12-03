#!/usr/bin/env python3
"""Generate fictitious CLB access log files for testing.

Produces plain .log files matching the Classic Load Balancer access log format
documented at:
https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/access-log-collection.html

Usage:
    python3 tools/generate_clb_access_logs.py <output_dir> [--requests N] [--files N]
"""

import argparse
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

BACKEND_IPS = ["10.0.1.10", "10.0.1.11", "10.0.1.12"]

# IPv6 backend pool built the same way, using the 2001:db8:cafe::N prefix.
BACKEND_IPS_V6 = ["2001:db8:cafe::10", "2001:db8:cafe::11", "2001:db8:cafe::12"]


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

ELB_NAME = "my-test-clb"

# Listener types: (name, weight, is_http, uses_tls)
# HTTP: http scheme, no TLS fields
# HTTPS: https scheme, TLS fields populated
# TCP: no HTTP semantics, no TLS
# SSL: no HTTP semantics, TLS fields populated
LISTENER_TYPES = [
    ("http", 0.35, True, False),
    ("https", 0.40, True, True),
    ("tcp", 0.15, False, False),
    ("ssl", 0.10, False, True),
]


def _weighted_listener():
    """Return (listener_name, is_http, uses_tls)."""
    r = random.random()
    cumulative = 0.0
    for name, weight, is_http, uses_tls in LISTENER_TYPES:
        cumulative += weight
        if r < cumulative:
            return name, is_http, uses_tls
    return LISTENER_TYPES[0][0], LISTENER_TYPES[0][2], LISTENER_TYPES[0][3]


def _weighted_status():
    """Return (elb_status, backend_status) for HTTP/HTTPS listeners."""
    r = random.random()
    if r < 0.82:
        return "200", "200"
    elif r < 0.87:
        return "301", "301"
    elif r < 0.90:
        return "404", "404"
    elif r < 0.92:
        return "403", "403"
    elif r < 0.93:
        return "502", "0"
    elif r < 0.935:
        return "502", "502"
    elif r < 0.945:
        return "503", "0"
    elif r < 0.95:
        return "503", "503"
    elif r < 0.96:
        return "504", "0"
    elif r < 0.965:
        return "504", "504"
    elif r < 0.975:
        return "400", "0"
    elif r < 0.98:
        return "400", "400"
    elif r < 0.985:
        return "405", "0"
    elif r < 0.99:
        return "405", "405"
    elif r < 0.993:
        return "408", "0"
    elif r < 0.996:
        return "408", "408"
    else:
        return "500", "500"


def _latency():
    """Return (request_processing, backend_processing, response_processing) in seconds."""
    req = random.uniform(0.000010, 0.001)
    backend = random.expovariate(1 / 0.02)  # mean 20ms
    resp = random.uniform(0.000010, 0.001)
    return f"{req:.6f}", f"{backend:.6f}", f"{resp:.6f}"


def generate_log_line(timestamp, ipv6_ratio=0.0):
    """Generate a single CLB access log line."""
    listener, is_http, uses_tls = _weighted_listener()
    client_ip = _pick_ip(CLIENT_IPS, CLIENT_IPS_V6, ipv6_ratio)
    client_port = random.randint(1024, 65535)
    ts_iso = timestamp.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    # ~5% chance of backend unreachable (applies to all listener types)
    backend_unreachable = random.random() < 0.05

    if backend_unreachable:
        backend_field = "-"
        req_time, bk_time, resp_time = "-1", "-1", "-1"
        if is_http:
            elb_status, backend_status = random.choice([
                ("502", "0"), ("503", "0"), ("504", "0")
            ])
        else:
            elb_status, backend_status = "-", "-"
    else:
        backend_ip = _pick_ip(BACKEND_IPS, BACKEND_IPS_V6, ipv6_ratio)
        backend_port = 80
        # AWS writes endpoints bare as ip:port with the port after the last colon
        # and no brackets, so an IPv6 backend renders like 2001:db8:cafe::10:80,
        # matching the Athena regexes the parser relies on.
        backend_field = f"{backend_ip}:{backend_port}"
        req_time, bk_time, resp_time = _latency()
        if is_http:
            elb_status, backend_status = _weighted_status()
        else:
            # TCP/SSL listeners have no HTTP status codes
            elb_status, backend_status = "-", "-"

    received = random.randint(0, 5000)
    sent = random.randint(50, 50000)

    # Request line and user_agent depend on listener type
    if is_http:
        domain = random.choice(DOMAIN_NAMES)
        path = random.choice(PATHS)
        method = random.choices(
            ["GET", "POST", "PUT", "DELETE", "HEAD", "PATCH"],
            weights=[75, 12, 5, 3, 3, 2]
        )[0]
        scheme = "https" if uses_tls else "http"
        port = 443 if uses_tls else 80
        request_field = f'"{method} {scheme}://{domain}:{port}{path} HTTP/1.1"'
        user_agent = f'"{random.choice(USER_AGENTS)}"'
    else:
        # TCP/SSL: request is "- - - ", user_agent is "-"
        request_field = '"- - - "'
        user_agent = '"-"'

    # SSL/TLS fields
    ssl_cipher = "ECDHE-RSA-AES128-GCM-SHA256" if uses_tls else "-"
    ssl_protocol = "TLSv1.2" if uses_tls else "-"

    fields = [
        ts_iso,
        ELB_NAME,
        f"{client_ip}:{client_port}",
        backend_field,
        req_time,
        bk_time,
        resp_time,
        elb_status,
        backend_status,
        str(received),
        str(sent),
        request_field,
        user_agent,
        ssl_cipher,
        ssl_protocol,
    ]
    return " ".join(fields)


def generate_logs(output_dir, num_requests=1000, num_files=3, ipv6_ratio=0.0):
    """Generate CLB access log files in the output directory."""
    os.makedirs(output_dir, exist_ok=True)

    base_time = datetime(2024, 3, 15, 14, 30, 0, tzinfo=timezone.utc)
    requests_per_file = num_requests // num_files

    for i in range(num_files):
        file_end_time = base_time + timedelta(minutes=5 * (i + 1))
        # LB node IPs in the filename stay IPv4: modules/parser_common.py's filename
        # regex only recognises IPv4 node IPs.
        filename = (
            f"123456789012_elasticloadbalancing_us-east-1_"
            f"{ELB_NAME}_"
            f"{file_end_time.strftime('%Y%m%dT%H%MZ')}_"
            # RFC 5737 documentation range, so no real public address appears in test data.
            f"198.51.100.{10+i}_"
            f"{random.randbytes(4).hex()}.log"
        )
        filepath = os.path.join(output_dir, filename)

        with open(filepath, "w") as f:
            for j in range(requests_per_file):
                offset = timedelta(seconds=random.uniform(0, 300))
                ts = file_end_time - timedelta(minutes=5) + offset
                f.write(generate_log_line(ts, ipv6_ratio) + "\n")

        print(f"  Created: {filename} ({requests_per_file} entries)")

    print(f"\nGenerated {num_requests} log entries across {num_files} files in: {output_dir}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate fictitious CLB access logs for testing")
    parser.add_argument("output_dir", help="Directory to write .log files to")
    parser.add_argument("--requests", type=int, default=1000, help="Total number of log entries (default: 1000)")
    parser.add_argument("--files", type=int, default=3, help="Number of .log files to create (default: 3)")
    parser.add_argument(
        "--ipv6-ratio", type=float, default=0.0,
        help="Fraction (0.0-1.0) of clients and backends that use IPv6 addresses (default: 0.0)",
    )
    args = parser.parse_args()

    if not 0.0 <= args.ipv6_ratio <= 1.0:
        parser.error("--ipv6-ratio must be between 0.0 and 1.0")

    generate_logs(args.output_dir, args.requests, args.files, ipv6_ratio=args.ipv6_ratio)
