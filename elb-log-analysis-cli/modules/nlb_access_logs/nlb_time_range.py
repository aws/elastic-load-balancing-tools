TITLE = "Time Range Summary"

DESCRIPTION = """Shows the first and last timestamps found in the NLB access logs,
the duration covered, total connection count, and the load balancer endpoint IPs."""

import gzip
import os
from tabulate import tabulate


def run(log_dir, run_context=None):
    """Parse NLB access logs and display time range."""
    first_ts = None
    last_ts = None
    total = 0
    node_ips = set()

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.split(' ')
                if len(fields) < 22:
                    continue
                total += 1
                ts = fields[2]
                if first_ts is None or ts < first_ts:
                    first_ts = ts
                if last_ts is None or ts > last_ts:
                    last_ts = ts
                dest = fields[6]
                if ':' in dest:
                    node_ips.add(dest.rsplit(':', 1)[0])

    if not first_ts:
        print("\nNo valid log entries found.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    from datetime import datetime
    fmt = '%Y-%m-%dT%H:%M:%S'
    try:
        t1 = datetime.strptime(first_ts[:19], fmt)
        t2 = datetime.strptime(last_ts[:19], fmt)
        duration = int((t2 - t1).total_seconds() / 60)
    except ValueError:
        duration = '-'

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")
    print(f"\n{'─'*60}")

    table = [[first_ts, last_ts, duration, f"{total:,}"]]
    headers = ['First Entry (UTC)', 'Last Entry (UTC)', 'Duration (min)', 'Total Connections']
    print(tabulate(table, headers=headers, tablefmt='github', showindex=False))
    print(f"\n{'─'*60}")
    print(f"\n  Load Balancer Endpoints\n")
    sorted_ips = sorted(node_ips)
    for i in range(0, len(sorted_ips), 6):
        print(f"  {', '.join(sorted_ips[i:i+6])}")

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back to the report menu...")
