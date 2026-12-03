TITLE = "Top Talking Clients"

DESCRIPTION = """Ranks client IPs by connection count to identify the heaviest connection sources.
IPs with a high percentage of total connections may indicate aggressive clients,
connection storms, misconfigured retry logic, or carrier grade NAT (CGNAT) where
many users share a single public IP address."""

import gzip
import os
from collections import Counter
import pandas as pd
from tabulate import tabulate


def run(log_dir, run_context=None, top_n=20):
    """Parse ALB connection logs and display top client IPs by connection count."""
    # Stream logs into a Counter so memory is bounded by the number of unique
    # client IPs, not the total line count. Counter keeps first-seen order and
    # the stable sort below breaks count ties the same way value_counts does.
    client_counts = Counter()

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.split(' ')
                if len(fields) < 2:
                    continue
                client_counts[fields[1]] += 1

    if not client_counts:
        print("\nNo valid log entries found.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    total = sum(client_counts.values())
    counts = (pd.Series(client_counts, dtype='int64')
              .sort_values(ascending=False, kind='stable').head(top_n).reset_index())
    counts.columns = ['Client IP', 'Connections']
    counts['% of Total'] = (counts['Connections'] / total * 100).round(1)

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")
    print(f"\n{'─'*60}")
    print(f"\n  Top {top_n} client talkers ({total:,} total connections)\n")
    print(tabulate(counts.values.tolist(), headers=counts.columns.tolist(), tablefmt='github', showindex=False))

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back to the report menu...")
