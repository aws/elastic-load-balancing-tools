TITLE = "Time Range Summary"

DESCRIPTION = """Shows the first and last timestamps found in the CLB access logs,
the duration covered, and the load balancer node IPs that produced log files."""

import os
import re
from datetime import datetime
from tabulate import tabulate


def _extract_node_ips(log_dir):
    """Extract unique LB node IPs from log filenames."""
    ips = set()
    for filename in os.listdir(log_dir):
        if not filename.endswith('.log'):
            continue
        m = re.search(r'_(\d+\.\d+\.\d+\.\d+)_[^_]+\.log$', filename)
        if m:
            ips.add(m.group(1))
    return sorted(ips)


def run(log_dir, run_context=None):
    """Parse CLB access logs and display the time range covered."""
    earliest = None
    latest = None

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log'):
            continue
        with open(os.path.join(log_dir, filename), 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.split(' ')
                try:
                    ts = datetime.fromisoformat(fields[0].replace('Z', '+00:00'))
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
    node_ips = _extract_node_ips(log_dir)

    table = [[
        earliest.strftime('%Y-%m-%dT%H:%M:%SZ'),
        latest.strftime('%Y-%m-%dT%H:%M:%SZ'),
        f"{minutes:.1f}",
    ]]

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")
    print(f"\n{'─'*60}")
    print(tabulate(table, headers=['First Entry (UTC)', 'Last Entry (UTC)', 'Duration (min)'], tablefmt='github', showindex=False))
    print(f"\n{'─'*60}")
    print(f"\n  Load Balancer Nodes\n")
    for i in range(0, len(node_ips), 6):
        print(f"  {', '.join(node_ips[i:i+6])}")

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back to the report menu...")
