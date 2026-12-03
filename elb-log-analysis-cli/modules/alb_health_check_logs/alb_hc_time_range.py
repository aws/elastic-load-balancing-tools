TITLE = "Time Range Summary"

DESCRIPTION = """Shows the first and last timestamps found in the ALB health check logs,
the duration covered, total check count, and the load balancer node IPs that
produced log files."""

import gzip
import os
from datetime import datetime
from tabulate import tabulate
from modules.alb_health_check_logs.parser import get_node_ip, node_ip_from_filename


def _extract_node_ips(log_dir):
    """Extract unique LB node IPs from the in-line node IP field or the filename."""
    ips = set()
    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        # S3 access logging embeds the node IP in the filename, so resolve it directly
        # without a second decompression pass. Only CloudWatch single-file delivery
        # (no filename IP) requires scanning lines for the in-line node IP field.
        filename_ip = node_ip_from_filename(filename)
        if filename_ip is not None:
            ips.add(filename_ip)
            continue
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                ip = get_node_ip(line, filename)
                if ip != 'unknown':
                    ips.add(ip)
    return sorted(ips)


def run(log_dir, run_context=None):
    """Parse ALB health check logs and display the time range covered."""
    earliest = None
    latest = None
    total_checks = 0

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.strip().split(' ')
                if len(fields) < 8:
                    continue
                total_checks += 1
                try:
                    ts = datetime.fromisoformat(fields[1].replace('Z', '+00:00'))
                except (ValueError, IndexError):
                    continue
                if earliest is None or ts < earliest:
                    earliest = ts
                if latest is None or ts > latest:
                    latest = ts

    if earliest is None:
        print("\nNo valid timestamps found in log files.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    duration = latest - earliest
    minutes = duration.total_seconds() / 60

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")
    print(f"\n{'─'*60}")

    node_ips = _extract_node_ips(log_dir)
    table = [[
        earliest.strftime('%Y-%m-%dT%H:%M:%SZ'),
        latest.strftime('%Y-%m-%dT%H:%M:%SZ'),
        f"{minutes:.1f}",
        f"{total_checks:,}",
    ]]
    print(tabulate(table, headers=['First Entry (UTC)', 'Last Entry (UTC)', 'Duration (min)', 'Total Checks'], tablefmt='github', showindex=False))
    print(f"\n{'─'*60}")
    print(f"\n  Load Balancer Nodes\n")
    for i in range(0, len(node_ips), 6):
        print(f"  {', '.join(node_ips[i:i+6])}")

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back to the report menu...")
