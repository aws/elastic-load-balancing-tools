TITLE = "Connection Duration"

DESCRIPTION = """Shows connection time percentiles (P99, P80, P50, MAX, AVG, MIN) per NLB
endpoint. Connection time is the total time from TCP connection to closure, in milliseconds."""

import gzip
import os
import pandas as pd
from tabulate import tabulate


def run(log_dir, run_context=None):
    """Parse NLB access logs and display connection duration analysis."""
    rows = []

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.split(' ')
                if len(fields) < 22:
                    continue
                try:
                    conn_time = float(fields[7])
                except ValueError:
                    continue
                if conn_time < 0:
                    continue
                rows.append({'destination': fields[6], 'connection_time': conn_time})

    if not rows:
        print("\nNo valid log entries found.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    df = pd.DataFrame(rows)

    def _stats(series):
        return [
            f"{series.quantile(0.99):.1f}",
            f"{series.quantile(0.80):.1f}",
            f"{series.quantile(0.50):.1f}",
            f"{series.max():.1f}",
            f"{series.mean():.1f}",
            f"{series.min():.1f}",
        ]

    headers = ['P99', 'P80', 'P50', 'MAX', 'AVG', 'MIN']

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")

    # Per endpoint
    print(f"\n{'─'*60}")
    print(f"\n  Connection Time Per Endpoint (ms):\n")
    table = []
    for dest in sorted(df['destination'].unique()):
        series = df[df['destination'] == dest]['connection_time']
        table.append([dest] + _stats(series))
    print(tabulate(table, headers=['Endpoint'] + headers, tablefmt='github', showindex=False))

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back to the report menu...")
