TITLE = "TLS Handshake Latency"

DESCRIPTION = """Shows TLS handshake latency percentiles, latency over time, per-node breakdown,
and per TLS version/cipher analysis. Identifies the slowest clients and helps detect
node-specific issues, cipher performance differences, or time-correlated latency spikes."""

import gzip
import os
import pandas as pd
from tabulate import tabulate
from modules.alb_connection_logs.parser import node_ip_from_filename, node_ip_from_line, minute_key


def run(log_dir, run_context=None):
    """Parse ALB connection logs and display TLS handshake latency analysis."""
    rows = []

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        filename_node = node_ip_from_filename(filename)
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.split(' ')
                if len(fields) < 7:
                    continue
                try:
                    latency = float(fields[6])
                except ValueError:
                    continue
                node = filename_node or node_ip_from_line(line) or 'unknown'
                ts = fields[0]
                # A malformed timestamp gives None: the line still counts in the
                # summary tables but is left out of the over-time table.
                minute = minute_key(ts)
                client_ip = fields[1]
                tls_protocol = fields[4] if len(fields) > 4 else '-'
                tls_cipher = fields[5] if len(fields) > 5 else '-'
                rows.append((client_ip, latency, minute, node, tls_protocol, tls_cipher))

    if not rows:
        print("\nNo valid TLS handshake latency data found.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    df = pd.DataFrame(rows, columns=['client_ip', 'latency', 'minute', 'node', 'tls_protocol', 'tls_cipher'])

    # Percentile summary
    percentiles = [0.99, 0.95, 0.9, 0.8, 0.5]
    stats = df['latency'].quantile(percentiles)
    summary = [[f"p{int(p*100)}", f"{val*1000:.2f}"] for p, val in stats.items()]
    summary.append(['max', f"{df['latency'].max()*1000:.2f}"])
    summary.append(['avg', f"{df['latency'].mean()*1000:.2f}"])
    summary.append(['min', f"{df['latency'].min()*1000:.2f}"])

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")
    print(f"\n{'─'*60}")
    print(f"\n  Overall Percentile Summary:\n")
    print(tabulate(summary, headers=['Percentile', 'Latency (ms)'], tablefmt='github', showindex=False))

    # Latency over time (per minute)
    time_df = df[df['minute'].notna()].copy()
    if not time_df.empty:
        time_stats = time_df.groupby('minute')['latency'].agg(
            p99=lambda x: x.quantile(0.99),
            p50=lambda x: x.quantile(0.5),
            max='max',
            avg='mean',
            min='min'
        ) * 1000  # convert to ms
        time_stats.index = pd.to_datetime(time_stats.index, format='%Y-%m-%dT%H:%M')
        full_range = pd.date_range(start=time_stats.index.min(), end=time_stats.index.max(), freq='min')
        time_stats = time_stats.reindex(full_range)
        time_stats.index = time_stats.index.strftime('%Y-%m-%dT%H:%M')
        time_stats = time_stats.round(2).fillna('-')

        print(f"\n{'─'*60}")
        print(f"\n  Latency Over Time (ms):\n")
        print(tabulate(time_stats, headers=['Minute (UTC)', 'P99', 'P50', 'MAX', 'AVG', 'MIN'], tablefmt='github', showindex=True))

    # Per-node latency
    node_stats = df.groupby('node')['latency'].agg(
        count='size',
        p99=lambda x: x.quantile(0.99),
        p50=lambda x: x.quantile(0.5),
        max='max',
        avg='mean',
        min='min'
    )
    node_stats[['p99', 'p50', 'max', 'avg', 'min']] = (node_stats[['p99', 'p50', 'max', 'avg', 'min']] * 1000).round(2)
    node_stats = node_stats.sort_values('p99', ascending=False).reset_index()
    node_stats.columns = ['Node', 'Count', 'p99 (ms)', 'p50 (ms)', 'Max (ms)', 'Avg (ms)', 'Min (ms)']

    print(f"\n{'─'*60}")
    print(f"\n  Latency Per ALB Node (ms):\n")
    print(tabulate(node_stats.values.tolist(), headers=node_stats.columns.tolist(), tablefmt='github', showindex=False))

    # Per TLS version/cipher latency
    tls_stats = df.groupby(['tls_protocol', 'tls_cipher'])['latency'].agg(
        count='size',
        p99=lambda x: x.quantile(0.99),
        p50=lambda x: x.quantile(0.5),
        max='max',
        avg='mean',
        min='min'
    )
    tls_stats[['p99', 'p50', 'max', 'avg', 'min']] = (tls_stats[['p99', 'p50', 'max', 'avg', 'min']] * 1000).round(2)
    tls_stats = tls_stats.sort_values('p99', ascending=False).reset_index()
    tls_stats.columns = ['TLS Version', 'Cipher', 'Count', 'p99 (ms)', 'p50 (ms)', 'Max (ms)', 'Avg (ms)', 'Min (ms)']

    print(f"\n{'─'*60}")
    print(f"\n  Latency Per TLS Version/Cipher (ms):\n")
    print(tabulate(tls_stats.values.tolist(), headers=tls_stats.columns.tolist(), tablefmt='github', showindex=False))

    # Top slowest clients
    client_all = df.groupby('client_ip').agg(
        connections=('latency', 'size'),
        max_ms=('latency', lambda x: x.max() * 1000),
        avg_ms=('latency', lambda x: x.mean() * 1000),
    ).sort_values('max_ms', ascending=False)
    client_stats = client_all.head(20).reset_index()
    client_stats['max_ms'] = client_stats['max_ms'].round(2)
    client_stats['avg_ms'] = client_stats['avg_ms'].round(2)
    client_stats.columns = ['Client IP', 'Connections', 'Max (ms)', 'Avg (ms)']

    print(f"\n{'─'*60}")
    print(f"\n  Top 20 Clients by Max Handshake Latency (of {len(client_all):,} distinct, {len(df):,} handshakes):\n")
    print(tabulate(client_stats.values.tolist(), headers=client_stats.columns.tolist(), tablefmt='github', showindex=False))

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back to the report menu...")
