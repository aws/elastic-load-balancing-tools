#!/usr/bin/env python3
"""Generate fictitious ALB health check log files for testing.

Produces gzip-compressed .log.gz files matching the ALB health check log format
documented at:
https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-health-check-logs.html

Usage:
    python3 tools/generate_alb_health_check_logs.py <output_dir> [--checks N] [--files N]
"""

import argparse
import gzip
import os
import random
from datetime import datetime, timedelta, timezone

# --- Configuration -----------------------------------------------------------

TARGET_IPS = ["172.31.20.97", "172.31.20.98", "172.31.31.9", "172.31.31.10", "172.31.40.5"]
TARGET_PORT = 80

# IPv6 target pool, built the same way (same size) as the IPv4 TARGET_IPS pool
# above so the skew is preserved within each address family. Uses the RFC 3849 IPv6
# documentation prefix 2001:db8:cafe::N for targets.
TARGET_IPS_V6 = [
    "2001:db8:cafe::10", "2001:db8:cafe::11", "2001:db8:cafe::12",
    "2001:db8:cafe::13", "2001:db8:cafe::14",
]


def _pick_ip(ipv4_pool, ipv6_pool, ipv6_ratio):
    """Pick from the IPv6 pool with probability ipv6_ratio, else the IPv4 pool.

    Selection within the chosen pool is uniform, matching how IPv4 addresses were
    always chosen, so the existing skew is preserved per address family.
    """
    # Short-circuit the default (ratio <= 0) path so the RNG sequence stays identical to the original IPv4-only generator.
    if ipv6_ratio <= 0:
        return random.choice(ipv4_pool)
    pool = ipv6_pool if random.random() < ipv6_ratio else ipv4_pool
    return random.choice(pool)

TARGET_GROUPS = ["web-targets", "api-targets", "internal-targets"]

LAMBDA_ARNS = [
    "arn:aws:lambda:us-east-1:123456789012:function:health-responder",
    "arn:aws:lambda:us-east-1:123456789012:function:api-handler",
]

ELB_NAME = "app/my-test-alb/50dc6c495c0c9188"

# Load balancer node IPs. Each generated file represents ONE ALB node, so the
# node IP embedded in the filename and the in-line ip_address (field 10) of every
# line in that file are the same value. Files are assigned round-robin across this
# small pool so only a handful of distinct node IPs appear (as a real internal ALB).
NODE_IPS = ["10.0.32.10", "10.0.33.11", "10.0.34.12"]

# (type, weight, is_lambda)
CHECK_TYPES = [
    ("http", 0.45, False),
    ("https", 0.30, False),
    ("h2", 0.10, False),
    ("grpc", 0.05, False),
    ("lambda", 0.10, True),
]

FAILURE_REASONS = [
    ("TimedOut", 0.40),
    ("ConnectionReset", 0.15),
    ("ResponseCodeMismatch", 0.15),
    ("ResponseStringMismatch", 0.05),
    ("InternalError", 0.02),
    ("TargetError", 0.08),
    ("GRPCStatusHeaderEmpty", 0.02),
    ("GRPCUnexpectedStatus", 0.03),
]


def _weighted_type():
    """Return (type_name, is_lambda)."""
    r = random.random()
    cumulative = 0.0
    for name, weight, is_lambda in CHECK_TYPES:
        cumulative += weight
        if r < cumulative:
            return name, is_lambda
    return CHECK_TYPES[0][0], CHECK_TYPES[0][2]


def _weighted_failure_reason(check_type):
    """Return a failure reason code appropriate for the check type."""
    # Filter GRPC reasons to only grpc type
    if check_type == "grpc":
        reasons = FAILURE_REASONS
    else:
        reasons = [(r, w) for r, w in FAILURE_REASONS if not r.startswith("GRPC")]
    total = sum(w for _, w in reasons)
    r = random.random() * total
    cumulative = 0.0
    for reason, weight in reasons:
        cumulative += weight
        if r < cumulative:
            return reason
    return reasons[0][0]


def generate_log_line(timestamp, node_ip, ipv6_ratio=0.0):
    """Generate a single ALB health check log line."""
    check_type, is_lambda = _weighted_type()

    if is_lambda:
        target_addr = random.choice(LAMBDA_ARNS)
    else:
        # AWS writes the target bare as ip:port with the port after the last colon
        # and no brackets, so an IPv6 target renders like 2001:db8:cafe::10:80,
        # matching the Athena regexes the parser relies on.
        target_addr = f"{_pick_ip(TARGET_IPS, TARGET_IPS_V6, ipv6_ratio)}:{TARGET_PORT}"

    target_group = random.choice(TARGET_GROUPS)

    # ~85% pass, ~15% fail
    is_pass = random.random() < 0.85

    if is_pass:
        latency = random.uniform(0.001, 0.100)
        status = "PASS"
        status_code = "200"
        reason_code = "-"
    else:
        reason_code = _weighted_failure_reason(check_type)
        status = "FAIL"
        if reason_code == "TimedOut":
            latency = random.uniform(5.0, 30.0)
            status_code = "-"
        elif reason_code == "ConnectionReset":
            latency = random.uniform(1.0, 10.0)
            status_code = "-"
        elif reason_code == "ResponseCodeMismatch":
            latency = random.uniform(0.005, 0.200)
            status_code = random.choice(["301", "302", "404", "403"])
        elif reason_code == "TargetError":
            latency = random.uniform(0.010, 0.500)
            status_code = random.choice(["500", "502", "503", "504"])
        elif reason_code in ("GRPCStatusHeaderEmpty", "GRPCUnexpectedStatus"):
            latency = random.uniform(0.005, 0.100)
            status_code = "200"
        else:
            latency = random.uniform(0.001, 0.050)
            status_code = "-"

    ts_iso = timestamp.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    fields = [
        check_type,
        ts_iso,
        f"{latency:.9f}",
        target_addr,
        target_group,
        status,
        status_code,
        reason_code,
        ELB_NAME,
        node_ip,
    ]
    return " ".join(fields)


def generate_logs(output_dir, num_checks=500, num_files=3, ipv6_ratio=0.0):
    """Generate ALB health check log files in the output directory."""
    os.makedirs(output_dir, exist_ok=True)

    base_time = datetime(2024, 3, 15, 14, 30, 0, tzinfo=timezone.utc)
    checks_per_file = num_checks // num_files

    for i in range(num_files):
        file_end_time = base_time + timedelta(minutes=5 * (i + 1))
        node_ip = NODE_IPS[i % len(NODE_IPS)]
        # LB node IPs in the filename stay IPv4: modules/parser_common.py's filename
        # regex only recognises IPv4 node IPs.
        filename = (
            f"health_check_log_123456789012_elasticloadbalancing_us-east-1_"
            f"app.my-test-alb.50dc6c495c0c9188_"
            f"{file_end_time.strftime('%Y%m%dT%H%MZ')}_"
            f"{node_ip}_"
            f"{random.randbytes(4).hex()}.log.gz"
        )
        filepath = os.path.join(output_dir, filename)

        with gzip.open(filepath, "wt") as f:
            for j in range(checks_per_file):
                offset = timedelta(seconds=random.uniform(0, 300))
                ts = file_end_time - timedelta(minutes=5) + offset
                f.write(generate_log_line(ts, node_ip, ipv6_ratio) + "\n")

        print(f"  Created: {filename} ({checks_per_file} entries)")

    print(f"\nGenerated {num_checks} health check log entries across {num_files} files in: {output_dir}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate fictitious ALB health check logs for testing")
    parser.add_argument("output_dir", help="Directory to write .log.gz files to")
    parser.add_argument("--checks", type=int, default=500, help="Total number of log entries (default: 500)")
    parser.add_argument("--files", type=int, default=3, help="Number of .log.gz files to create (default: 3)")
    parser.add_argument(
        "--ipv6-ratio", type=float, default=0.0,
        help="Fraction (0.0-1.0) of targets that use IPv6 addresses (default: 0.0)",
    )
    args = parser.parse_args()

    if not 0.0 <= args.ipv6_ratio <= 1.0:
        parser.error("--ipv6-ratio must be between 0.0 and 1.0")

    generate_logs(args.output_dir, args.checks, args.files, ipv6_ratio=args.ipv6_ratio)
