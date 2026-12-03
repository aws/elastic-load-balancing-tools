TITLE = "Top Client Talkers"

DESCRIPTION = """Ranks client IPs by request count to identify the heaviest traffic sources.
IPs with a high percentage of total requests may indicate aggressive clients, scrapers,
misconfigured retry logic, or carrier grade NAT (CGNAT) where many users share a single
public IP address."""

import os
from collections import Counter
import pandas as pd
from tabulate import tabulate


def run(log_dir, run_context=None, top_n=20):
    """Parse CLB access logs and display top client IPs by request count."""
    # Stream logs into a Counter so memory is bounded by the number of unique
    # client IPs, not the total line count. Counter keeps first-seen order and
    # the stable sort below breaks count ties the same way value_counts does.
    client_counts = Counter()

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log'):
            continue
        with open(os.path.join(log_dir, filename), 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.split(' ')
                if len(fields) < 3:
                    continue
                client_counts[fields[2].rsplit(':', 1)[0]] += 1

    if not client_counts:
        print("\nNo valid log entries found.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    total = sum(client_counts.values())
    counts = (pd.Series(client_counts, dtype='int64')
              .sort_values(ascending=False, kind='stable').head(top_n).reset_index())
    counts.columns = ['Client IP', 'Requests']
    counts['% of Total'] = (counts['Requests'] / total * 100).round(1)

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")
    print(f"\n{'─'*60}")
    print(f"\n  Top {top_n} client talkers ({total:,} total requests)\n")
    print(tabulate(counts.values.tolist(), headers=counts.columns.tolist(), tablefmt='github', showindex=False))

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back to the report menu...")
