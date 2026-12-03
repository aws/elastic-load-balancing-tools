TITLE = "TLS Handshake Latency"

DESCRIPTION = """Shows TLS handshake time percentiles per NLB destination, per TLS
version/cipher combination, and top 20 clients by average handshake time. Helps
identify clients or configurations causing slow TLS negotiations."""

import gzip
import os
import pandas as pd
from tabulate import tabulate


def run(log_dir, run_context=None):
    """Parse NLB access logs and display TLS handshake latency analysis."""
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
                    hs_time = float(fields[8])
                except ValueError:
                    continue
                if hs_time < 0:
                    continue
                rows.append({
                    'tls_handshake_time': hs_time,
                    'client': fields[5],
                    'destination': fields[6],
                    'tls_version': fields[15],
                    'cipher': fields[14],
                    'timestamp': fields[2],
                })

    if not rows:
        print("\nNo valid log entries found.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    df = pd.DataFrame(rows)

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")

    # Summary percentiles per destination
    print(f"\n{'─'*60}")
    print(f"\n  TLS Handshake Time by Destination (ms):\n")
    headers = ['P99', 'P95', 'P90', 'P80', 'P50', 'MAX', 'AVG', 'MIN']
    dest_table = []
    for name, group in sorted(df.groupby('destination')):
        hs = group['tls_handshake_time']
        dest_table.append([name,
            f"{hs.quantile(0.99):.1f}",
            f"{hs.quantile(0.95):.1f}",
            f"{hs.quantile(0.90):.1f}",
            f"{hs.quantile(0.80):.1f}",
            f"{hs.quantile(0.50):.1f}",
            f"{hs.max():.1f}",
            f"{hs.mean():.1f}",
            f"{hs.min():.1f}",
            f"{len(group)}",
        ])
    print(tabulate(dest_table, headers=['Destination'] + headers + ['Connections'], tablefmt='github', showindex=False))

    # Per TLS version and cipher combination
    print(f"\n{'─'*60}")
    print(f"\n  TLS Handshake Time by Version/Cipher (ms):\n")
    vc_table = []
    for (ver, cipher), group in sorted(df.groupby(['tls_version', 'cipher'])):
        hs = group['tls_handshake_time']
        vc_table.append([ver, cipher,
            f"{hs.quantile(0.99):.1f}",
            f"{hs.quantile(0.80):.1f}",
            f"{hs.quantile(0.50):.1f}",
            f"{hs.max():.1f}",
            f"{hs.mean():.1f}",
            f"{hs.min():.1f}",
            f"{len(group)}",
        ])
    vc_headers = ['TLS Version', 'Cipher', 'P99', 'P80', 'P50', 'MAX', 'AVG', 'MIN', 'Connections']
    print(tabulate(vc_table, headers=vc_headers, tablefmt='github', showindex=False))

    # Top 20 slowest clients by average handshake time
    df['client_ip'] = df['client'].str.rsplit(':', n=1).str[0]
    client_stats = df.groupby(['client_ip', 'tls_version', 'cipher'])['tls_handshake_time'].agg(['mean', 'count']).reset_index()
    print(f"\n{'─'*60}")
    print(f"\n  Top 20 Clients by Avg TLS Handshake Time (per Version/Cipher) (of {len(client_stats):,} distinct client/version/cipher combinations, {len(df):,} handshakes):\n")
    client_stats.columns = ['Client IP', 'TLS Version', 'Cipher', 'Avg Handshake (ms)', 'Connections']
    client_stats['Avg Handshake (ms)'] = client_stats['Avg Handshake (ms)'].round(1)
    client_stats = client_stats.nlargest(20, 'Avg Handshake (ms)')
    print(tabulate(client_stats, headers='keys', tablefmt='github', showindex=False))

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back to the report menu...")
