TITLE = "Request Count Over Time"

DESCRIPTION = """Shows request count per ALB node per minute to identify front-end request imbalance.
If one node is handling significantly more traffic than others, this can impact 
workload performance and the load balancer's ability to scale effectively. You can also filter 
by client IP address to see how that client's traffic is distributed across load balancer nodes."""

import gzip
import os
from collections import Counter
import pandas as pd
from tabulate import tabulate
from modules.alb_access_logs.parser import parse_line, node_ip_from_filename, node_ip_from_line, normalize_ip_input, minute_key


def run(log_dir, run_context=None):
    """Parse ALB access logs and display request count per node over time."""
    # Stream logs into a Counter keyed by (minute, node, client_ip) so memory
    # is bounded by the number of unique keys, not the total line count.
    key_counts = Counter()

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        filename_node = node_ip_from_filename(filename)
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = parse_line(line)
                if fields is None:
                    continue
                ts = fields[21] if fields[21] != '0' else fields[1]
                minute = minute_key(ts)
                if minute is None:
                    continue
                node = filename_node or node_ip_from_line(line) or 'unknown'
                client_ip = fields[3].rsplit(':', 1)[0]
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
        if client_ip:
            print(f"{TITLE} - Client {client_ip}")
        else:
            print(f"{TITLE}")
        print(f"{'='*60}")
        print(f"\n{DESCRIPTION}")
        print(f"\n{'─'*60}")
        print(f"\n  Times are in UTC, grouped per minute. Columns are ALB nodes.\n")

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
    print("  • ISP or resolver overriding the ALB DNS TTL of 60 seconds,")
    print("    causing clients to connect to the same load balancer node for extended periods.")
    print("  • Client software such as Nginx, HA Proxy, JVM based runtime environment")
    print("    configured to resolve DNS once at startup instead of per request.")
    print()
    print("  💡 Recommendations:")
    print("  • ALBs have dynamic IP addresses that will change over time during")
    print("    scaling and node replacement activity. Do not hard code IP addresses")
    print("    into client side applications. Instead use Alias / CNAME records")
    print("    pointing at the load balancer FQDN.")
    print("  • If using client software such as Nginx, HA Proxy, JVM based runtime")
    print("    environment, refer to vendor documentation to make sure that DNS")
    print("    is resolved on an ongoing basis during runtime instead of only")
    print("    once at startup.")
    print("  • If clients are maintaining persistent connections to individual")
    print("    load balancer node IP addresses for longer than needed, consider")
    print("    reducing the HTTP client keepalive duration.")
    print()
    print("  ℹ️  Note:")
    print("  • Client requests shifting to newly introduced load balancer IP addresses")
    print("    is expected during organic scaling or node replacement activity.")
    print("  • If one Availability Zone becomes unavailable or has no healthy targets,")
    print("    the load balancer IP addresses for that zone will be removed from DNS.")
    print()
    print("  📄 Documentation:")
    print("  • ELB request routing - https://docs.aws.amazon.com/elasticloadbalancing/latest/userguide/how-elastic-load-balancing-works.html#request-routing")
    print("  • ALB HTTP client keep-alive duration - https://docs.aws.amazon.com/elasticloadbalancing/latest/application/edit-load-balancer-attributes.html#http-client-keep-alive-duration")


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

        _print_pivot(filtered, client_ip=client_ip)
