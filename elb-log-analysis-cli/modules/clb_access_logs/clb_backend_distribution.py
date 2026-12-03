TITLE = "Backend Distribution"

DESCRIPTION = """Shows request distribution across backend instances.
Uneven distribution may indicate sticky sessions, AZ imbalance, or unhealthy targets
causing traffic to concentrate on fewer backends."""

import os
from collections import Counter
import pandas as pd
from tabulate import tabulate


def run(log_dir, run_context=None):
    """Parse CLB access logs and display backend request distribution."""
    # Stream logs into a Counter so memory is bounded by the number of unique
    # backends, not the total line count. Counter keeps first-seen order and
    # the stable sort below breaks count ties the same way value_counts does.
    backend_counts = Counter()

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log'):
            continue
        with open(os.path.join(log_dir, filename), 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.split(' ')
                if len(fields) < 4:
                    continue
                backend = fields[3].rsplit(':', 1)[0]
                if backend == '-':
                    continue
                backend_counts[backend] += 1

    if not backend_counts:
        print("\nNo valid log entries with backend responses found.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    total = sum(backend_counts.values())

    # Overall backend distribution
    overall = (pd.Series(backend_counts, dtype='int64')
               .sort_values(ascending=False, kind='stable').reset_index())
    overall.columns = ['Backend IP', 'Requests']
    overall['% of Total'] = (overall['Requests'] / total * 100).round(1)

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")
    print(f"\n{'─'*60}")

    print(f"\n  Overall ({total:,} requests):\n")
    print(tabulate(overall.values.tolist(), headers=overall.columns.tolist(), tablefmt='github', showindex=False))

    # Helper text
    print(f"\n{'─'*60}")
    print()
    print("  ⚠️  Possible causes of uneven backend request distribution:")
    print("  • Sticky sessions enabled - all requests from a session go to")
    print("    the same backend, causing imbalance as new backends are")
    print("    introduced with fewer clients stuck to them.")
    print("  • Cross-zone load balancing disabled - unequal healthy backends")
    print("    across AZs means some backends receive a disproportionate")
    print("    share of traffic.")
    print("  • Unhealthy backends - failed health checks remove backends")
    print("    from rotation, concentrating traffic on remaining healthy")
    print("    instances.")
    print("  • Unequal instance capacity - backends with different instance")
    print("    types may process requests at different rates.")
    print()
    print("  💡 Recommendations:")
    print("  • Verify all backends are healthy (check HealthyHostCount metric).")
    print("  • Check if sticky sessions are enabled and whether they are")
    print("    required. Distributed session tracking via Redis/Memcached")
    print("    might be a better fit for the workload.")
    print("  • Ensure backends are evenly distributed across enabled")
    print("    Availability Zones.")
    print("  • Consider enabling cross-zone load balancing, such that a")
    print("    frontend traffic imbalance does not translate to a backend")
    print("    imbalance.")
    print()
    print("  ℹ️  Note:")
    print("  • Some backends may seem to have received fewer requests")
    print("    if they were registered during the logging window.")
    print()
    print("  📄 Documentation:")
    print("  • Fix unequal traffic routing - https://repost.aws/knowledge-center/elb-fix-unequal-traffic-routing")

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back to the report menu...")
