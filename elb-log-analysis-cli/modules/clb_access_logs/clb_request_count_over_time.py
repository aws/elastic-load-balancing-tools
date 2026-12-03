TITLE = "Request Count Over Time"

DESCRIPTION = """Shows request count per CLB node per minute to identify front-end imbalance.
If one node is handling significantly more traffic than others, it may indicate
DNS caching, sticky clients, or AZ imbalance. Optionally filter by a specific
client IP to see how that client's traffic is distributed across nodes."""

import os
from collections import Counter
import pandas as pd
from tabulate import tabulate

from modules.parser_common import minute_key, normalize_ip_input


def run(log_dir, run_context=None):
    """Parse CLB access logs and display request count per node over time."""
    # Stream logs into a Counter keyed by (minute, node, client_ip) so memory
    # is bounded by the number of unique keys, not the total line count.
    key_counts = Counter()

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log'):
            continue
        # CLB log filenames: <account>_elasticloadbalancing_<region>_<lb-name>_<end-time>_<node-ip>_<random>.log
        parts = filename.rsplit('.', 1)[0].split('_')
        node = parts[-2] if len(parts) >= 6 else 'unknown'

        with open(os.path.join(log_dir, filename), 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.split(' ')
                ts = fields[0]
                minute = minute_key(ts)
                if minute is None:
                    continue
                client_ip = fields[2].rsplit(':', 1)[0] if len(fields) > 2 else ''
                key_counts[(minute, node, client_ip)] += 1

    if not key_counts:
        print("\nNo valid log entries found.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    df = pd.DataFrame(
        [(minute, node, ip, n) for (minute, node, ip), n in key_counts.items()],
        columns=['minute', 'node', 'client_ip', 'count'],
    ).astype({'count': 'int64'})

    def _print_pivot(data, client_ip=None):
        pivot = data.groupby(['minute', 'node'])['count'].sum().unstack(fill_value=0)
        pivot.index = pd.to_datetime(pivot.index, format='%Y-%m-%dT%H:%M')
        full_range = pd.date_range(start=pivot.index.min(), end=pivot.index.max(), freq='min')
        pivot = pivot.reindex(full_range, fill_value=0)
        pivot.index = pivot.index.strftime('%Y-%m-%dT%H:%M')
        pivot['Total'] = pivot.sum(axis=1)

        print(f"\n{'='*60}")
        # client_ip is only set on the non-interactive per-client drill-down;
        # interactive callers pass no client_ip, keeping their header unchanged.
        if client_ip:
            print(f"{TITLE} - Client {client_ip}")
        else:
            print(f"{TITLE}")
        print(f"{'='*60}")
        print(f"\n{DESCRIPTION}")
        print(f"\n{'─'*60}")
        print(f"\n  Times are in UTC, grouped per minute. Columns are CLB nodes.\n")

        node_cols = [c for c in pivot.columns if c != 'Total']
        if len(node_cols) <= 7:
            print(tabulate(pivot, headers=['Minute (UTC)'] + pivot.columns.tolist(), tablefmt='github', showindex=True))
        else:
            for i in range(0, len(node_cols), 7):
                chunk_cols = node_cols[i:i+7] + ['Total']
                chunk = pivot[chunk_cols]
                if i > 0:
                    print(f"\n{'─'*60}\n")
                print(tabulate(chunk, headers=['Minute (UTC)'] + chunk_cols, tablefmt='github', showindex=True))

    _print_pivot(df)

    # Imbalance detection
    node_counts = df.groupby('node')['count'].sum()
    num_nodes = len(node_counts)
    if num_nodes > 1:
        expected_pct = 100.0 / num_nodes
        max_pct = (node_counts.max() / node_counts.sum() * 100)
        deviation = max_pct - expected_pct
        if deviation > 15:
            print(f"\n  ⚠️  Imbalance detected: busiest node has {max_pct:.1f}% of requests")
            print(f"      (expected ~{expected_pct:.0f}% with {num_nodes} nodes, deviation: +{deviation:.1f}%)")
        else:
            print(f"\n  ✅ Distribution is balanced (max deviation: +{deviation:.1f}% from expected {expected_pct:.0f}% per node)")

    print(f"\n{'─'*60}")
    print()
    print("  ⚠️  Possible causes of front-end imbalance:")
    print("  • ISP or resolver overriding the CLB DNS TTL of 60 seconds,")
    print("    causing clients to connect to the same load balancer node for extended periods.")
    print("  • Client software such as Nginx, HA Proxy, JVM based runtime environment")
    print("    configured to resolve DNS once at startup instead of per request.")
    print()
    print("  ℹ️  Note:")
    print("  • All requests shifting to new load balancer IP addresses is normal")
    print("    during organic scaling or node replacement activity.")
    print()
    print("  💡 Recommendations:")
    print("  • CLBs have dynamic IP addresses that will change over time during")
    print("    scaling and maintenance activity. Do not hard code IP addresses")
    print("    into client side applications. Instead use Alias / CNAME records")
    print("    pointing at the load balancer FQDN.")
    print("  • If using client software such as Nginx, HA Proxy, JVM based runtime")
    print("    environment, refer to vendor documentation to make sure that DNS")
    print("    is resolved on an ongoing basis during runtime instead of only")
    print("    once at startup.")
    print()
    print("  📄 Documentation:")
    print("  • ELB request routing - https://docs.aws.amazon.com/elasticloadbalancing/latest/userguide/how-elastic-load-balancing-works.html#request-routing")

    # Non-interactive drill-down: filter by a single named client IP. Client IP
    # is unbounded (thousands in real logs), so with no explicit drill-down the
    # per-client breakdown is skipped entirely to keep a scripted run bounded;
    # the caller must name a client to break it down. Interactive prompt below
    # unchanged.
    if run_context is not None and not run_context.interactive:
        if not run_context.drill_down:
            print("\n  Per-client breakdown skipped. Pass --drill-down <client_ip> "
                  "to break down a specific client.")
            return
        ip = normalize_ip_input(run_context.drill_down)
        filtered = df[df['client_ip'] == ip]
        if filtered.empty:
            print(f"\nNo requests found for client IP: {ip}")
            return
        _print_pivot(filtered, client_ip=ip)
        return

    # Prompt for client IP filter in a loop
    while True:
        client_ip = normalize_ip_input(input("\n🔍 Enter a client IP to filter by (e.g., 192.168.1.10) or press Enter to go back: "))
        if not client_ip:
            return

        filtered = df[df['client_ip'] == client_ip]
        if filtered.empty:
            print(f"\nNo requests found for client IP: {client_ip}")
            continue

        _print_pivot(filtered)
