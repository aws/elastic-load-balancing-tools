TITLE = "Front-end Imbalance"

DESCRIPTION = """Shows new TLS connection count per NLB endpoint (IP:port) using the
tls_connection_creation_time field to identify front-end imbalance. If one NLB endpoint
is handling significantly more new TLS connections than others, it may indicate DNS
caching. You can also filter by client IP address to see how that client's connections
are distributed across NLB endpoints."""

import gzip
import os
from collections import Counter
import pandas as pd
from tabulate import tabulate

from modules.parser_common import normalize_ip_input


def run(log_dir, run_context=None):
    """Parse NLB access logs and display connection distribution per endpoint."""
    # Stream logs into a Counter keyed by (destination, client_ip, tls minute)
    # so memory is bounded by the number of unique keys, not the total line
    # count. Counter keeps first-seen order, so the stable ranking below breaks
    # count ties exactly as value_counts on the raw rows would.
    key_counts = Counter()

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.split(' ')
                if len(fields) < 22:
                    continue
                key_counts[(fields[6], fields[5].rsplit(':', 1)[0], fields[21].strip()[:16])] += 1

    if not key_counts:
        print("\nNo valid log entries found.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    df = pd.DataFrame(
        [(dest, ip, tls_time, n) for (dest, ip, tls_time), n in key_counts.items()],
        columns=['destination', 'client_ip', 'tls_conn_time', 'count'],
    ).astype({'count': 'int64'})

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")

    # Overall counts per endpoint (only new TLS connections)
    tls_all = df[df['tls_conn_time'] != '-']
    tls_total = int(tls_all['count'].sum())
    print(f"\n{'─'*60}")
    print(f"\n  New TLS Connections by Endpoint ({tls_total:,} total):\n")
    by_dest = (tls_all.groupby('destination', sort=False)['count'].sum()
               .sort_values(ascending=False, kind='stable').reset_index())
    by_dest.columns = ['Endpoint', 'Connections']
    by_dest['%'] = (by_dest['Connections'] / tls_total * 100).round(1)
    print(tabulate(by_dest, headers='keys', tablefmt='github', showindex=False))

    # Imbalance detection
    num_endpoints = len(by_dest)
    if num_endpoints > 1:
        expected_pct = 100.0 / num_endpoints
        max_pct = by_dest['%'].max()
        deviation = max_pct - expected_pct
        if deviation > 15:
            print(f"\n  ⚠️  Imbalance detected: highest endpoint has {max_pct}% of connections")
            print(f"      (expected ~{expected_pct:.0f}% with {num_endpoints} endpoints, deviation: +{deviation:.1f}%)")
        else:
            print(f"\n  ✅ Distribution is balanced (max deviation: +{deviation:.1f}% from expected {expected_pct:.0f}% per endpoint)")

    # TLS connection creation time per minute per endpoint
    tls_df = df[df['tls_conn_time'] != '-'].copy()
    # Drop malformed tls_connection_creation_time values (NaT) from the over-time
    # table only; they are still counted per endpoint above.
    tls_df['tls_minute'] = pd.to_datetime(tls_df['tls_conn_time'], format='%Y-%m-%dT%H:%M', errors='coerce')
    tls_df = tls_df.dropna(subset=['tls_minute'])
    if not tls_df.empty:
        tls_range = pd.date_range(tls_df['tls_minute'].min(), tls_df['tls_minute'].max(), freq='min')
        tls_pivot = tls_df.groupby(['tls_minute', 'destination'])['count'].sum().unstack(fill_value=0)
        tls_pivot = tls_pivot.reindex(tls_range, fill_value=0)
        tls_pivot.index = tls_pivot.index.strftime('%Y-%m-%dT%H:%M')
        tls_pivot.index.name = 'Time (UTC)'

        print(f"\n{'─'*60}")
        print(f"\n  New TLS Connections Per Endpoint Over Time:\n")
        if len(tls_pivot.columns) > 7:
            cols = list(tls_pivot.columns)
            for i in range(0, len(cols), 7):
                chunk = tls_pivot[cols[i:i+7]]
                if i > 0:
                    print()
                print(tabulate(chunk, headers=['Time (UTC)'] + chunk.columns.tolist(), tablefmt='github', showindex=True))
        else:
            print(tabulate(tls_pivot, headers=['Time (UTC)'] + tls_pivot.columns.tolist(), tablefmt='github', showindex=True))

    print(f"\n{'─'*60}")
    print()
    print("  ⚠️  Possible causes of front-end imbalance:")
    print("  •  ISP or resolver overriding the NLB DNS TTL of 60 seconds,")
    print("     causing clients to connect to the same node for extended")
    print("     periods.")
    print("  •  Client software such as Nginx, HA Proxy, JVM based runtime")
    print("     environment configured to resolve DNS once at startup")
    print("     instead of per connection.")
    print("  •  Availability Zone DNS affinity causes DNS to")
    print("     favor the NLB endpoint in the client's own AZ. This is expected")
    print("     to produce imbalance proportional to the number of clients")
    print("     per Availability Zone.")
    print("  •  A zonal shift (ARC) is active, removing the NLB IP for the")
    print("     affected AZ from DNS and shifting traffic to remaining zones.")
    print("  •  All targets in an AZ are unhealthy and cross-zone load balancing")
    print("     is disabled, causing the NLB IP for that AZ to be removed")
    print("     from DNS.")
    print()
    print("  🚨 Risks of unintended front-end imbalance:")
    print("  •  Overloaded NLB endpoints may exhaust port allocations,")
    print("     causing connection failures (PortAllocationErrorCount).")
    print("  •  Targets behind the overloaded endpoint receive")
    print("     disproportionate traffic, risking resource exhaustion")
    print("     and increased latency.")
    print("  •  Reduced fault tolerance - if the overloaded endpoint")
    print("     fails, a larger proportion of traffic is disrupted.")
    print()
    print("  💡 Recommendations:")
    print("  •  NLBs have static IP addresses per AZ (or Elastic IPs), but")
    print("     DNS still returns multiple IPs. Clients should rotate across")
    print("     all returned addresses.")
    print("  •  If using client software such as Nginx, HA Proxy, JVM based")
    print("     runtime environment, refer to vendor documentation to make")
    print("     sure that DNS is resolved on an ongoing basis during runtime")
    print("     instead of only once at startup.")
    print("  •  If imbalance is unexpected, check whether Availability Zone")
    print("     DNS affinity is enabled and consider switching to the default")
    print("     'Any Availability Zone' routing policy.")
    print("  •  If an NLB endpoint is missing from DNS, check target health")
    print("     in that AZ. All targets being unhealthy with cross-zone load")
    print("     balancing disabled will remove the AZ IP from DNS.")
    print()
    print("  📄 Documentation:")
    print("  • NLB availability zones - https://docs.aws.amazon.com/elasticloadbalancing/latest/network/network-load-balancers.html#availability-zones")
    print("  • Zonal DNS affinity - https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-load-balancer-attributes.html#zonal-dns-affinity")
    print("  • Zonal shift (ARC) - https://docs.aws.amazon.com/elasticloadbalancing/latest/network/zonal-shift.html")
    print("  • DNS name resolution - https://docs.aws.amazon.com/elasticloadbalancing/latest/network/load-balancer-troubleshooting.html#dns-name-resolution")

    # Non-interactive drill-down: filter by a single named client IP. Client IP
    # is unbounded (thousands in real logs), so with no explicit drill-down the
    # per-client breakdown is skipped entirely to keep a scripted run bounded;
    # the caller must name a client to break it down. Interactive prompt below
    # unchanged.
    def _print_client(client_ip):
        """Print the per-client endpoint distribution and over-time tables.

        Shared by the interactive prompt and the non-interactive drill-down so
        both code paths render identical output.
        """
        client_df = df[df['client_ip'] == client_ip].copy()
        if client_df.empty:
            print(f"\nNo connections found for client IP: {client_ip}")
            return

        c_tls = client_df[client_df['tls_conn_time'] != '-'].copy()
        if c_tls.empty:
            print(f"\nNo new TLS connections found for client IP: {client_ip}")
            return

        client_total = int(c_tls['count'].sum())

        # Connections by endpoint
        print(f"\n{'─'*60}")
        print(f"\n  New TLS Connections by Endpoint for {client_ip} ({client_total:,} total):\n")
        by_dest_c = (c_tls.groupby('destination', sort=False)['count'].sum()
                     .sort_values(ascending=False, kind='stable').reset_index())
        by_dest_c.columns = ['Endpoint', 'Connections']
        by_dest_c['%'] = (by_dest_c['Connections'] / client_total * 100).round(1)
        print(tabulate(by_dest_c, headers='keys', tablefmt='github', showindex=False))

        # TLS connections over time per endpoint. Malformed tls_connection_creation_time
        # values (NaT) are dropped here only; they are still counted per endpoint above.
        c_tls['tls_minute'] = pd.to_datetime(c_tls['tls_conn_time'], format='%Y-%m-%dT%H:%M', errors='coerce')
        c_tls = c_tls.dropna(subset=['tls_minute'])
        if not c_tls.empty:
            c_tls_range = pd.date_range(c_tls['tls_minute'].min(), c_tls['tls_minute'].max(), freq='min')
            c_tls_pivot = c_tls.groupby(['tls_minute', 'destination'])['count'].sum().unstack(fill_value=0)
            c_tls_pivot = c_tls_pivot.reindex(c_tls_range, fill_value=0)
            c_tls_pivot.index = c_tls_pivot.index.strftime('%Y-%m-%dT%H:%M')
            c_tls_pivot.index.name = 'Time (UTC)'

            print(f"\n{'─'*60}")
            print(f"\n  New TLS Connections Per Endpoint Over Time for {client_ip}:\n")
            if len(c_tls_pivot.columns) > 7:
                cols = list(c_tls_pivot.columns)
                for i in range(0, len(cols), 7):
                    chunk = c_tls_pivot[cols[i:i+7]]
                    if i > 0:
                        print()
                    print(tabulate(chunk, headers=['Time (UTC)'] + chunk.columns.tolist(), tablefmt='github', showindex=True))
            else:
                print(tabulate(c_tls_pivot, headers=['Time (UTC)'] + c_tls_pivot.columns.tolist(), tablefmt='github', showindex=True))

    if run_context is not None and not run_context.interactive:
        if not run_context.drill_down:
            print("\n  Per-client breakdown skipped. Pass --drill-down <client_ip> "
                  "to break down a specific client.")
            return
        _print_client(normalize_ip_input(run_context.drill_down))
        return

    # Prompt for client IP filter in a loop
    while True:
        client_ip = normalize_ip_input(input("\n🔍 Enter a client IP to filter by (e.g., 192.168.1.10) or press Enter to go back: "))
        if not client_ip:
            return

        _print_client(client_ip)
