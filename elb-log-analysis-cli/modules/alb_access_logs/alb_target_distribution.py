TITLE = "Target Request Distribution"

DESCRIPTION = """Shows request distribution across targets, overall and per target group.
Uneven distribution may indicate sticky sessions, AZ imbalance, or unhealthy targets
causing traffic to concentrate on fewer backends."""

import gzip
import os
from collections import Counter
import pandas as pd
from tabulate import tabulate
from modules.alb_access_logs.parser import parse_line


def run(log_dir, run_context=None):
    """Parse ALB access logs and display target request distribution."""
    # Stream logs into a Counter keyed by (target, target_group) so memory is
    # bounded by the number of unique pairs, not the total line count. Counter
    # keeps first-seen order, so the stable ranking below breaks count ties
    # exactly as value_counts on the raw rows would.
    pair_counts = Counter()

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = parse_line(line)
                if fields is None:
                    continue
                # Preserve the full target:port. Containerised targets (ECS/EKS) can share
                # one IP across many ephemeral ports, so the IP alone is not a unique target.
                target = fields[4]
                if target == '-':
                    continue
                tg_arn = fields[16]
                # Extract targetgroup/name/id from arn:aws:elasticloadbalancing:...:targetgroup/name/id
                tg_name = tg_arn.split(':')[-1] if ':' in tg_arn else tg_arn
                pair_counts[(target, tg_name)] += 1

    if not pair_counts:
        print("\nNo valid log entries with target responses found.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    df = pd.DataFrame(
        [(target, tg, n) for (target, tg), n in pair_counts.items()],
        columns=['target', 'target_group', 'count'],
    ).astype({'count': 'int64'})
    total = int(df['count'].sum())

    # Overall target distribution
    overall = (df.groupby('target', sort=False)['count'].sum()
               .sort_values(ascending=False, kind='stable').reset_index())
    overall.columns = ['Target:Port', 'Requests']
    overall['% of Total'] = (overall['Requests'] / total * 100).round(1)

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")
    print(f"\n{'─'*60}")

    print(f"\n  Overall:\n")
    print(tabulate(overall.values.tolist(), headers=overall.columns.tolist(), tablefmt='github', showindex=False))

    # Per target group
    target_groups = df['target_group'].unique()
    if len(target_groups) > 1:
        for tg in sorted(target_groups):
            tg_df = df[df['target_group'] == tg]
            tg_total = int(tg_df['count'].sum())
            tg_counts = (tg_df.groupby('target', sort=False)['count'].sum()
                         .sort_values(ascending=False, kind='stable').reset_index())
            tg_counts.columns = ['Target:Port', 'Requests']
            tg_counts['% of TG'] = (tg_counts['Requests'] / tg_total * 100).round(1)
            print(f"\n{'─'*60}")
            print(f"\n  Target Group: {tg} ({tg_total:,} requests)\n")
            print(tabulate(tg_counts.values.tolist(), headers=tg_counts.columns.tolist(), tablefmt='github', showindex=False))

    # Helper text
    print(f"\n{'─'*60}")
    print()
    print("  ⚠️  Possible causes of uneven target request distribution:")
    print("  • Sticky sessions enabled - All requests from a session go to the")
    print("    same target causing imbalance over time as new targets are introduced")
    print("    will have less clients stuck to them.")
    print("  • Clients caching DNS beyond the TTL of 60 seconds - For example an")
    print("    ISP overriding DNS TTL, or software like Nginx / HA Proxy / JVM based")
    print("    clients by default being configured to resolve DNS once at startup")
    print("    instead of per request.")
    print("  • Cross Zone Load Balancing Disabled - Unequal healthy targets across")
    print("    AZs - if some AZs have fewer healthy targets, those targets receive")
    print("    a disproportionate share of traffic.")
    print("  • Cross Zone Load Balancing Disabled - DNS caching: A front end traffic")
    print("    imbalance will translate to backend imbalance between AZs.")
    print("  • Long-lived WebSocket connections - persistent connections remain pinned")
    print("    to a single target for their lifetime, skewing traffic distribution.")
    print("  • Unhealthy targets - failed health checks remove targets from rotation,")
    print("    thus concentrating traffic on remaining healthy targets.")
    print("  • Least outstanding requests routing algorithm (LOR) - Unequal target")
    print("    capacity - targets with different instance types or resources may")
    print("    process requests at different rates.")
    print("  • Least outstanding requests routing algorithm (LOR) - Targets generating")
    print("    error responses quickly may receive more requests.")
    print()
    print("  💡 Recommendations:")
    print("  • Verify all targets are healthy in the target group.")
    print("  • Check if sticky sessions are enabled and whether they are required.")
    print("    Distributed session tracking via Redis/Memcached might be a better")
    print("    fit for the workload.")
    print("  • Ensure targets are evenly distributed across enabled Availability Zones.")
    print("  • Ensure clients honor the DNS TTL and do not cache DNS lookups")
    print("    indefinitely on startup.")
    print("  • Consider enabling Cross Zone Load Balancing, such that a frontend")
    print("    traffic imbalance does not translate to a backend imbalance.")
    print("  • Review HTTP persistent connection duration - short-lived HTTP connections")
    print("    distribute more evenly (referring to HTTP MaxKeepAliveRequests on the")
    print("    target application).")
    print()
    print("  📄 Documentation:")
    print("  • Fix unequal traffic routing - https://repost.aws/knowledge-center/elb-fix-unequal-traffic-routing")

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back to the report menu...")
