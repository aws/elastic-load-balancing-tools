TITLE = "HTTP 503 Analysis"

DESCRIPTION = """Investigates HTTP 503 (Service Unavailable) errors separated by origin.
Shows ELB-generated 503s (backend status 0) and backend-generated 503s separately,
each with over-time breakdown, per-node distribution, top URLs, and top clients."""

import os
import re
import pandas as pd
from tabulate import tabulate

from modules.parser_common import minute_key

REQUEST_RE = re.compile(r'"(\S+) (\S+) \S+"')


def _print_section(df, title, group_col, group_label):
    """Print a 503 investigation section for a subset of data."""
    total = len(df)

    print(f"\n{'─'*60}")
    print(f"\n  {title} ({total:,} errors)")

    # Over time
    time_counts = df['minute'].value_counts().sort_index()
    time_idx = pd.to_datetime(time_counts.index, format='%Y-%m-%dT%H:%M')
    time_counts.index = time_idx
    full_range = pd.date_range(start=time_idx.min(), end=time_idx.max(), freq='min')
    time_counts = time_counts.reindex(full_range, fill_value=0)
    time_table = [[ts.strftime('%Y-%m-%dT%H:%M'), count] for ts, count in time_counts.items()]

    print(f"\n  Over time:\n")
    print(tabulate(time_table, headers=['Minute (UTC)', '503 Count'], tablefmt='github', showindex=False))

    # Per group (node or backend)
    group_counts = df[group_col].value_counts().reset_index()
    group_counts.columns = [group_label, '503 Count']
    group_counts['%'] = (group_counts['503 Count'] / total * 100).round(1)

    print(f"\n{'─'*60}")
    print(f"\n  Per {group_label.lower()}:\n")
    print(tabulate(group_counts.values.tolist(), headers=group_counts.columns.tolist(), tablefmt='github', showindex=False))

    # Top URLs
    url_vc = df['request'].value_counts()
    url_counts = url_vc.head(20).reset_index()
    url_counts.columns = ['Request', '503 Count']

    print(f"\n{'─'*60}")
    print(f"\n  Top 20 Requests (of {len(url_vc):,} distinct, {total:,} errors):\n")
    print(tabulate(url_counts.values.tolist(), headers=url_counts.columns.tolist(), tablefmt='github', showindex=False))

    # Top clients
    client_vc = df['client_ip'].value_counts()
    client_counts = client_vc.head(20).reset_index()
    client_counts.columns = ['Client IP', '503 Count']

    print(f"\n{'─'*60}")
    print(f"\n  Top 20 Clients (of {len(client_vc):,} distinct, {total:,} errors):\n")
    print(tabulate(client_counts.values.tolist(), headers=client_counts.columns.tolist(), tablefmt='github', showindex=False))


def run(log_dir, run_context=None):
    """Parse CLB access logs and investigate 503 errors."""
    rows = []

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log'):
            continue
        parts = filename.rsplit('.', 1)[0].split('_')
        node = parts[-2] if len(parts) >= 6 else 'unknown'

        with open(os.path.join(log_dir, filename), 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.split(' ')
                if len(fields) < 12:
                    continue
                if fields[7] != '503':
                    continue
                ts = fields[0]
                minute = minute_key(ts)
                if minute is None:
                    continue
                client_ip = fields[2].rsplit(':', 1)[0]
                backend_status = fields[8]
                backend_ip = fields[3].rsplit(':', 1)[0]
                match = REQUEST_RE.search(line)
                if match:
                    method = match.group(1)
                    url = match.group(2)
                    if '://' in url:
                        path = '/' + url.split('/', 3)[-1] if url.count('/') > 2 else '/'
                    else:
                        path = url
                    request = f"{method} {path}"
                else:
                    request = '-'
                rows.append((minute, node, client_ip, request, backend_status, backend_ip))

    if not rows:
        print("\nNo 503 errors found in the logs.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back...")
        return

    df = pd.DataFrame(rows, columns=['minute', 'node', 'client_ip', 'request', 'backend_status', 'backend_ip'])

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")

    elb_generated = df[df['backend_status'] == '0']
    backend_generated = df[df['backend_status'] == '503']

    if not elb_generated.empty:
        _print_section(elb_generated, "Load balancer generated HTTP 503 errors", 'node', 'Load Balancer Node')
        print(f"\n{'─'*60}")
        print()
        print("  Either the load balancer or the registered instances are")
        print("    causing the error.")
        print()
        print("  ⚠️  Possible causes:")
        print("  • Insufficient capacity in the load balancer to handle")
        print("    the request (traffic spike).")
        print("  • There are no registered instances.")
        print("  • There are no healthy instances.")
        print("  • The Surge Queue is full.")
        print()
        print("  💡 Recommendations:")
        print("  • Capacity: should be transient (< few minutes). Avoid")
        print("    >100% traffic increase in <5 minutes.")
        print("  • Register at least one instance in every AZ the CLB")
        print("    is configured for.")
        print("  • Ensure healthy instances in every AZ; check")
        print("    HealthyHostCount metric.")
        print("  • Check SpilloverCount metric for surge queue overflow.")
        print("  • Enable cross-zone load balancing if you cannot ensure")
        print("    instances in each AZ.")
        print()
        print("  📄 Documentation:")
        print("  • CLB error messages - https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/ts-elb-error-message.html")
        print("  • Troubleshoot CLB HTTP 503 errors - https://repost.aws/knowledge-center/503-error-classic")

    if not backend_generated.empty:
        _print_section(backend_generated, "Backend target generated HTTP 503 errors", 'backend_ip', 'Backend Target')
        print(f"\n{'─'*60}")
        print()
        print("  The backend target itself returned HTTP 503 to the")
        print("    load balancer.")
        print()
        print("  💡 Recommendations:")
        print("  • Check the target application's capacity and health.")
        print("  • Review target application logs for resource exhaustion")
        print("    or service unavailability.")
        print("  • Refer to your application vendor documentation for")
        print("    error code specific guidance.")

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back...")
