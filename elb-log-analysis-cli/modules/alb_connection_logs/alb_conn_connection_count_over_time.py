TITLE = "Connection Count Over Time"

DESCRIPTION = """Shows total connection count per minute with optional per-node drill-down.
Helps identify connection spikes or drops and whether they are isolated to specific ALB nodes."""

import gzip
import os
from collections import Counter
import pandas as pd
from tabulate import tabulate
from modules.alb_connection_logs.parser import node_ip_from_filename, node_ip_from_line, minute_key


def run(log_dir, run_context=None):
    """Parse ALB connection logs and display connection count over time."""
    # Stream logs into a Counter keyed by (minute, node) so memory is bounded
    # by the number of unique keys, not the total line count.
    key_counts = Counter()

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        filename_node = node_ip_from_filename(filename)
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.split(' ')
                if len(fields) < 2:
                    continue
                ts = fields[0]
                minute = minute_key(ts)
                if minute is None:
                    continue
                node = filename_node or node_ip_from_line(line) or 'unknown'
                key_counts[(minute, node)] += 1

    if not key_counts:
        print("\nNo valid log entries found.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    df = pd.DataFrame(
        [(minute, node, n) for (minute, node), n in key_counts.items()],
        columns=['minute', 'node', 'count'],
    ).astype({'count': 'int64'})

    # Per-node over time
    pivot = df.groupby(['minute', 'node'])['count'].sum().unstack(fill_value=0)
    pivot.index = pd.to_datetime(pivot.index, format='%Y-%m-%dT%H:%M')
    full_range = pd.date_range(start=pivot.index.min(), end=pivot.index.max(), freq='min')
    pivot = pivot.reindex(full_range, fill_value=0)
    pivot.index = pivot.index.strftime('%Y-%m-%dT%H:%M')
    pivot['Total'] = pivot.sum(axis=1)

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")
    print(f"\n{'─'*60}")
    print(f"\n  Times are in UTC, grouped per minute.\n")

    # Default view: Total only
    total_df = pivot[['Total']]
    print(tabulate(total_df, headers=['Minute (UTC)', 'Total'], tablefmt='github', showindex=True))

    nodes = [c for c in pivot.columns if c != 'Total']

    # Non-interactive drill-down: show the named node(s), or the full per-node
    # breakdown when no target is given. Interactive prompt below unchanged.
    if run_context is not None and not run_context.interactive:
        if run_context.drill_down and run_context.drill_down.lower() != 'all':
            requested = [n.strip() for n in run_context.drill_down.split(',') if n.strip()]
            selected = [n for n in requested if n in nodes]
            unmatched = [n for n in requested if n not in nodes]
            if unmatched:
                print("Ignoring unknown node(s): " + ', '.join(unmatched))
            if not selected:
                print("No matching nodes found. Available nodes: " + ', '.join(nodes))
                return
        else:
            selected = nodes
        for i in range(0, len(selected), 7):
            chunk = selected[i:i+7]
            cols = chunk + ['Total']
            print(f"\n{'─'*60}")
            print(f"\n  Nodes: {', '.join(chunk)}\n")
            print(tabulate(pivot[cols], headers=['Minute (UTC)'] + cols, tablefmt='github', showindex=True))
        return

    while True:
        choice = input(f"\n🔍 Enter node IPs to drill down (comma-separated), 'all' for full breakdown, or Enter to go back: ").strip()
        if not choice:
            break
        if choice.lower() == 'all':
            selected = nodes
        else:
            requested = [n.strip() for n in choice.split(',') if n.strip()]
            selected = [n for n in requested if n in nodes]
            unmatched = [n for n in requested if n not in nodes]
            if unmatched:
                print("Ignoring unknown node(s): " + ', '.join(unmatched))
            if not selected:
                print("No matching nodes found. Available nodes: " + ', '.join(nodes))
                continue

        # Split into chunks of 7 nodes max per table
        for i in range(0, len(selected), 7):
            chunk = selected[i:i+7]
            cols = chunk + ['Total']
            print(f"\n{'─'*60}")
            print(f"\n  Nodes: {', '.join(chunk)}\n")
            print(tabulate(pivot[cols], headers=['Minute (UTC)'] + cols, tablefmt='github', showindex=True))
