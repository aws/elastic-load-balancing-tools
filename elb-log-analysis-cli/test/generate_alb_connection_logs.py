#!/usr/bin/env python3
"""Generate fictitious ALB connection log files for testing.

Produces gzip-compressed .log.gz files matching the ALB connection log format
documented at:
https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-connection-logs.html

Usage:
    python3 tools/generate_alb_connection_logs.py <output_dir> [--connections N] [--files N]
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

# TLSv1.2 ciphers use ECDHE key exchange
# TLSv1.3 ciphers use X25519 (or PQ-TLS variants)
TLS_CONFIG = [
    ("TLSv1.2", "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE"),
    ("TLSv1.2", "ECDHE-RSA-AES256-GCM-SHA384", "ECDHE"),
    ("TLSv1.3", "TLS_AES_128_GCM_SHA256", "X25519"),
    ("TLSv1.3", "TLS_AES_256_GCM_SHA384", "X25519"),
    ("TLSv1.3", "TLS_AES_128_GCM_SHA256", "X25519Kyber768Draft00"),
]

CERT_SUBJECTS = [
    "CN=app.example.com,O=Example Corp,L=Seattle,ST=Washington,C=US",
    "CN=client.example.com,O=Example Corp,L=Portland,ST=Oregon,C=US",
    "CN=service.internal,O=InternalCorp,L=Dublin,ST=Leinster,C=IE",
]

FAILURE_CODES = [
    "ClientCertMaxChainDepthExceeded",
    "ClientCertMaxSizeExceeded",
    "ClientCertCrlHit",
    "ClientCertCrlProcessingError",
    "ClientCertUntrusted",
    "ClientCertNotYetValid",
    "ClientCertExpired",
    "ClientCertTypeUnsupported",
    "ClientCertInvalid",
    "ClientCertPurposeInvalid",
    "ClientCertRejected",
    "UnmappedConnectionError",
]

# Failures where the cert was never successfully parsed/presented
NO_CERT_FAILURES = [
    "UnmappedConnectionError",
    "ClientCertMaxSizeExceeded",
    "ClientCertMaxChainDepthExceeded",
]

LISTENER_PORTS = [443, 443, 443, 8443, 80, 8080]  # weighted toward 443

ELB_NAME = "app/my-test-alb/50dc6c495c0c9188"

# Load balancer node IPs. Each generated file represents ONE ALB node, so the
# node IP embedded in the filename and the in-line ip_address (field 15) of every
# line in that file are the same value. Files are assigned round-robin across this
# small pool so only a handful of distinct node IPs appear (as a real internal ALB).
NODE_IPS = ["10.0.32.10", "10.0.33.11", "10.0.34.12"]


def generate_log_line(timestamp, node_ip, mtls_enabled=True, ipv6_ratio=0.0):
    """Generate a single ALB connection log line."""
    # client_ip is a standalone field (client_port is separate), so the address is
    # written bare with no brackets, e.g. 2001:db8:abcd::10.
    client_ip = _pick_ip(CLIENT_IPS, CLIENT_IPS_V6, ipv6_ratio)
    client_port = random.randint(1024, 65535)
    listener_port = random.choice(LISTENER_PORTS)
    ts_iso = timestamp.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    # HTTP listener (non-TLS)
    if listener_port in (80, 8080):
        fields = [
            ts_iso, client_ip, str(client_port), str(listener_port),
            "-", "-", "-", '"-"', "-", "-", "Success",
            f"TID_{random.randbytes(16).hex()}", "-", ELB_NAME, node_ip,
        ]
        return " ".join(fields)

    # HTTPS/TLS listener
    tls_protocol, tls_cipher, tls_keyexchange = random.choice(TLS_CONFIG)
    is_success = random.random() < 0.92

    if is_success:
        # Realistic handshake latency: 1-200ms
        handshake_latency = f"{random.uniform(0.001, 0.200):.3f}"
        tls_verify_status = "Success"
    else:
        handshake_latency = "-"
        failure_code = random.choice(FAILURE_CODES)
        tls_verify_status = f"Failed:{failure_code}"

    # mTLS cert fields
    if mtls_enabled:
        # Some failures happen before cert is parsed
        if not is_success and failure_code in NO_CERT_FAILURES:
            subject = '"-"'
            validity = "-"
            serial = "-"
        else:
            subject = f'"{random.choice(CERT_SUBJECTS)}"'
            not_before = (timestamp - timedelta(days=random.randint(30, 365))).strftime("%Y-%m-%dT%H:%M:%SZ")
            not_after = (timestamp + timedelta(days=random.randint(180, 1095))).strftime("%Y-%m-%dT%H:%M:%SZ")
            validity = f"NotBefore={not_before};NotAfter={not_after}"
            serial = f"{random.randbytes(8).hex().upper()}"
    else:
        subject = '"-"'
        validity = "-"
        serial = "-"

    conn_trace_id = f"TID_{random.randbytes(16).hex()}"

    fields = [
        ts_iso,
        client_ip,
        str(client_port),
        str(listener_port),
        tls_protocol,
        tls_cipher,
        handshake_latency,
        subject,
        validity,
        serial,
        tls_verify_status,
        conn_trace_id,
        tls_keyexchange,
        ELB_NAME,
        node_ip,
    ]
    return " ".join(fields)


def generate_logs(output_dir, num_connections=500, num_files=3, mtls_enabled=True, ipv6_ratio=0.0):
    """Generate ALB connection log files in the output directory."""
    os.makedirs(output_dir, exist_ok=True)

    base_time = datetime(2024, 3, 15, 14, 30, 0, tzinfo=timezone.utc)
    conns_per_file = num_connections // num_files

    for i in range(num_files):
        file_end_time = base_time + timedelta(minutes=5 * (i + 1))
        node_ip = NODE_IPS[i % len(NODE_IPS)]
        # LB node IPs in the filename stay IPv4: modules/parser_common.py's filename
        # regex only recognises IPv4 node IPs.
        filename = (
            f"conn_log_123456789012_elasticloadbalancing_us-east-1_"
            f"app.my-test-alb.50dc6c495c0c9188_"
            f"{file_end_time.strftime('%Y%m%dT%H%MZ')}_"
            f"{node_ip}_"
            f"{random.randbytes(4).hex()}.log.gz"
        )
        filepath = os.path.join(output_dir, filename)

        with gzip.open(filepath, "wt") as f:
            for j in range(conns_per_file):
                offset = timedelta(seconds=random.uniform(0, 300))
                ts = file_end_time - timedelta(minutes=5) + offset
                f.write(generate_log_line(ts, node_ip, mtls_enabled, ipv6_ratio) + "\n")

        print(f"  Created: {filename} ({conns_per_file} entries)")

    print(f"\nGenerated {num_connections} connection log entries across {num_files} files in: {output_dir}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate fictitious ALB connection logs for testing")
    parser.add_argument("output_dir", help="Directory to write .log.gz files to")
    parser.add_argument("--connections", type=int, default=500, help="Total number of log entries (default: 500)")
    parser.add_argument("--files", type=int, default=3, help="Number of .log.gz files to create (default: 3)")
    parser.add_argument("--no-mtls", action="store_true", help="Generate logs without mTLS cert fields")
    parser.add_argument(
        "--ipv6-ratio", type=float, default=0.0,
        help="Fraction (0.0-1.0) of clients that use IPv6 addresses (default: 0.0)",
    )
    args = parser.parse_args()

    if not 0.0 <= args.ipv6_ratio <= 1.0:
        parser.error("--ipv6-ratio must be between 0.0 and 1.0")

    generate_logs(args.output_dir, args.connections, args.files, mtls_enabled=not args.no_mtls,
                  ipv6_ratio=args.ipv6_ratio)
