#!/usr/bin/env python3
"""Generate fictitious NLB access log files for testing.

Produces gzip-compressed .log.gz files matching the NLB access log format
documented at:
https://docs.aws.amazon.com/elasticloadbalancing/latest/network/load-balancer-access-logs.html

Usage:
    python3 tools/generate_nlb_access_logs.py <output_dir> [--connections N] [--files N]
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
# RFC 3849 IPv6 documentation prefix 2001:db8:abcd::N for clients. The destination
# pool below is left IPv4 (see generate_log_line).
CLIENT_IPS_V6 = [
    "2001:db8:abcd::10", "2001:db8:abcd::11", "2001:db8:abcd::12",
    "2001:db8:abcd::13", "2001:db8:abcd::14", "2001:db8:abcd::15",
    "2001:db8:abcd::16", "2001:db8:abcd::17", "2001:db8:abcd::18",
    "2001:db8:abcd::19",
]

DESTINATION_IPS = ["203.0.113.185", "203.0.113.186", "203.0.113.187"]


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

# (tls_version, cipher, key_exchange)
TLS_CONFIG = [
    ("tlsv12", "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE"),
    ("tlsv12", "ECDHE-RSA-AES256-GCM-SHA384", "ECDHE"),
    ("tlsv12", "ECDHE-RSA-AES128-SHA", "ECDHE"),
    ("tlsv13", "TLS_AES_128_GCM_SHA256", "X25519"),
    ("tlsv13", "TLS_AES_256_GCM_SHA384", "X25519"),
    ("tlsv13", "TLS_AES_128_GCM_SHA256", "X25519Kyber768Draft00"),
]

# TLS alert codes clients may send
TLS_ALERTS = [42, 43, 44, 45, 46, 47, 48, 49, 50, 70, 71, 80, 86, 90, 112, 113]

ELB_ID = "net/my-test-nlb/c6e77e28c25b2234"
LISTENER_ID = "g3d4b5e8bb8464cd"
CERT_ARN = "arn:aws:acm:us-east-1:123456789012:certificate/2a108f19-aded-46b0-8493-c63eb1ef4a99"

DOMAIN_NAMES = [
    "my-test-nlb-c6e77e28c25b2234.elb.us-east-1.amazonaws.com",
    "api.example.com",
    "service.example.com",
    "backend.example.com",
    "-",  # no SNI
]


def generate_log_line(timestamp, ipv6_ratio=0.0):
    """Generate a single NLB access log line."""
    client_ip = _pick_ip(CLIENT_IPS, CLIENT_IPS_V6, ipv6_ratio)
    client_port = random.randint(1024, 65535)
    # Destination stays IPv4: the field is written bare as ip:port (port after the
    # last colon, no brackets), which is also how an IPv6 client:port renders,
    # e.g. 2001:db8:abcd::10:51234, matching the Athena regexes.
    dest_ip = random.choice(DESTINATION_IPS)
    dest_port = 443
    domain = random.choice(DOMAIN_NAMES)

    # ~8% TLS handshake failure
    is_failure = random.random() < 0.08

    if is_failure:
        # Failed handshake: TLS fields are -, short connection, alert may be present
        connection_time = random.randint(1, 20)
        tls_handshake_time = "-"
        incoming_tls_alert = str(random.choice(TLS_ALERTS)) if random.random() < 0.7 else "-"
        chosen_cert_arn = "-" if random.random() < 0.3 else CERT_ARN
        tls_cipher = "-"
        tls_version = "-"
        tls_keyexchange = "-"
        received = 0
        sent = 0
        alpn_fe = "-"
        alpn_be = "-"
        alpn_client = "-"
    else:
        tls_version, tls_cipher, tls_keyexchange = random.choice(TLS_CONFIG)
        # Connection duration: most short (5-500ms), some long-lived (seconds to minutes)
        if random.random() < 0.9:
            connection_time = random.randint(2, 500)
        else:
            connection_time = random.randint(500, 60000)
        tls_handshake_time = random.randint(1, 50)
        incoming_tls_alert = "-"
        chosen_cert_arn = CERT_ARN
        received = random.randint(50, 10000)
        sent = random.randint(100, 50000)

        # ALPN: ~30% of connections have ALPN configured
        if random.random() < 0.30:
            alpn_fe = random.choice(["h2", "http/1.1"])
            alpn_be = random.choice(["h2", "http/1.1"])
            alpn_client = random.choice([
                '"h2","http/1.1"',
                '"http/1.1"',
                '"h2","http/1.1","http/1.0"',
            ])
        else:
            alpn_fe = "-"
            alpn_be = "-"
            alpn_client = "-"

    creation_time = timestamp - timedelta(milliseconds=connection_time)
    ts_iso = timestamp.strftime("%Y-%m-%dT%H:%M:%S")
    creation_iso = creation_time.strftime("%Y-%m-%dT%H:%M:%S")

    fields = [
        "tls",                                      # type
        "2.0",                                      # version
        ts_iso,                                     # time
        ELB_ID,                                     # elb
        LISTENER_ID,                                # listener
        f"{client_ip}:{client_port}",               # client:port
        f"{dest_ip}:{dest_port}",                   # destination:port
        str(connection_time),                       # connection_time (ms)
        str(tls_handshake_time),                    # tls_handshake_time (ms)
        str(received),                              # received_bytes
        str(sent),                                  # sent_bytes
        str(incoming_tls_alert),                    # incoming_tls_alert
        chosen_cert_arn,                            # chosen_cert_arn
        "-",                                        # chosen_cert_serial (reserved)
        tls_cipher,                                 # tls_cipher
        tls_version,                                # tls_protocol_version
        tls_keyexchange,                            # tls_keyexchange
        domain,                                     # domain_name
        alpn_fe,                                    # alpn_fe_protocol
        alpn_be,                                    # alpn_be_protocol
        alpn_client,                                # alpn_client_preference_list
        creation_iso,                               # tls_connection_creation_time
    ]
    return " ".join(fields)


def generate_logs(output_dir, num_connections=500, num_files=3, ipv6_ratio=0.0):
    """Generate NLB access log files in the output directory."""
    os.makedirs(output_dir, exist_ok=True)

    base_time = datetime(2024, 3, 15, 14, 30, 0, tzinfo=timezone.utc)
    conns_per_file = num_connections // num_files

    for i in range(num_files):
        file_end_time = base_time + timedelta(minutes=5 * (i + 1))
        filename = (
            f"123456789012_elasticloadbalancing_us-east-1_"
            f"net.my-test-nlb.c6e77e28c25b2234_"
            f"{file_end_time.strftime('%Y%m%dT%H%MZ')}_"
            f"{random.randbytes(4).hex()}.log.gz"
        )
        filepath = os.path.join(output_dir, filename)

        with gzip.open(filepath, "wt") as f:
            for j in range(conns_per_file):
                offset = timedelta(seconds=random.uniform(0, 300))
                ts = file_end_time - timedelta(minutes=5) + offset
                f.write(generate_log_line(ts, ipv6_ratio) + "\n")

        print(f"  Created: {filename} ({conns_per_file} entries)")

    print(f"\nGenerated {num_connections} log entries across {num_files} files in: {output_dir}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate fictitious NLB access logs for testing")
    parser.add_argument("output_dir", help="Directory to write .log.gz files to")
    parser.add_argument("--connections", type=int, default=500, help="Total number of log entries (default: 500)")
    parser.add_argument("--files", type=int, default=3, help="Number of .log.gz files to create (default: 3)")
    parser.add_argument(
        "--ipv6-ratio", type=float, default=0.0,
        help="Fraction (0.0-1.0) of clients that use IPv6 addresses (default: 0.0)",
    )
    args = parser.parse_args()

    if not 0.0 <= args.ipv6_ratio <= 1.0:
        parser.error("--ipv6-ratio must be between 0.0 and 1.0")

    generate_logs(args.output_dir, args.connections, args.files, ipv6_ratio=args.ipv6_ratio)
