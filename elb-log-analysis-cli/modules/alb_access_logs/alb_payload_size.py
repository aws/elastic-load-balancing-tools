TITLE = "Average Payload Size"

DESCRIPTION = """Shows average request (received) and response (sent) payload sizes,
plus estimated throughput per second. Helps identify unexpectedly large payloads
that may contribute to latency or bandwidth issues."""

import gzip
import os
from datetime import datetime
from tabulate import tabulate


def run(log_dir, run_context=None):
    """Parse ALB access logs and display average payload sizes and throughput."""
    total_received = 0
    total_sent = 0
    count = 0
    earliest = None
    latest = None

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.split(' ')
                if len(fields) < 12:
                    continue
                try:
                    received = int(fields[10])
                    sent = int(fields[11])
                except ValueError:
                    continue
                total_received += received
                total_sent += sent
                count += 1
                try:
                    ts = datetime.fromisoformat(fields[1].replace('Z', '+00:00'))
                    if earliest is None or ts < earliest:
                        earliest = ts
                    if latest is None or ts > latest:
                        latest = ts
                except ValueError:
                    pass

    if count == 0:
        print("\nNo valid log entries found.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    avg_received = total_received / count
    avg_sent = total_sent / count

    row = [count, int(avg_received), int(avg_sent), total_received, total_sent]
    headers = ['Total Requests', 'Avg Received (bytes)', 'Avg Sent (bytes)', 'Total Received (bytes)', 'Total Sent (bytes)']

    if earliest and latest and latest > earliest:
        duration_secs = (latest - earliest).total_seconds()
        row.extend([int(total_received / duration_secs), int(total_sent / duration_secs)])
        headers.extend(['Recv/sec (bytes)', 'Sent/sec (bytes)'])

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")
    print(f"\n{'─'*60}")
    print(tabulate([row], headers=headers, tablefmt='github', showindex=False))

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back to the report menu...")
