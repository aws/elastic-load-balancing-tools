TITLE = "HTTP 408 Analysis"

DESCRIPTION = """Investigates HTTP 408 (Request Timeout) errors separated by origin.
Shows ELB-generated 408s (backend status 0) and backend-generated 408s separately,
each with over-time breakdown, per-node distribution, top URLs, and top clients."""

import os
import re
import pandas as pd
from tabulate import tabulate

from modules.parser_common import minute_key

REQUEST_RE = re.compile(r'"(\S+) (\S+) \S+"')


def _print_section(df, title, group_col, group_label):
    """Print a 408 investigation section for a subset of data."""
    total = len(df)

    print(f"\n{'─'*60}")
    print(f"\n  {title} ({total:,} errors)")

    time_counts = df['minute'].value_counts().sort_index()
    time_idx = pd.to_datetime(time_counts.index, format='%Y-%m-%dT%H:%M')
    time_counts.index = time_idx
    full_range = pd.date_range(start=time_idx.min(), end=time_idx.max(), freq='min')
    time_counts = time_counts.reindex(full_range, fill_value=0)
    time_table = [[ts.strftime('%Y-%m-%dT%H:%M'), count] for ts, count in time_counts.items()]

    print(f"\n  Over time:\n")
    print(tabulate(time_table, headers=['Minute (UTC)', '408 Count'], tablefmt='github', showindex=False))

    group_counts = df[group_col].value_counts().reset_index()
    group_counts.columns = [group_label, '408 Count']
    group_counts['%'] = (group_counts['408 Count'] / total * 100).round(1)

    print(f"\n{'─'*60}")
    print(f"\n  Per {group_label.lower()}:\n")
    print(tabulate(group_counts.values.tolist(), headers=group_counts.columns.tolist(), tablefmt='github', showindex=False))

    url_vc = df['request'].value_counts()
    url_counts = url_vc.head(20).reset_index()
    url_counts.columns = ['Request', '408 Count']

    print(f"\n{'─'*60}")
    print(f"\n  Top 20 Requests (of {len(url_vc):,} distinct, {total:,} errors):\n")
    print(tabulate(url_counts.values.tolist(), headers=url_counts.columns.tolist(), tablefmt='github', showindex=False))

    client_vc = df['client_ip'].value_counts()
    client_counts = client_vc.head(20).reset_index()
    client_counts.columns = ['Client IP', '408 Count']

    print(f"\n{'─'*60}")
    print(f"\n  Top 20 Clients (of {len(client_vc):,} distinct, {total:,} errors):\n")
    print(tabulate(client_counts.values.tolist(), headers=client_counts.columns.tolist(), tablefmt='github', showindex=False))


def run(log_dir, run_context=None):
    """Parse CLB access logs and investigate 408 errors."""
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
                if fields[7] != '408':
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
        print("\nNo 408 errors found in the logs.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back...")
        return

    df = pd.DataFrame(rows, columns=['minute', 'node', 'client_ip', 'request', 'backend_status', 'backend_ip'])

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")

    elb_generated = df[df['backend_status'] == '0']
    backend_generated = df[df['backend_status'] == '408']

    if not elb_generated.empty:
        _print_section(elb_generated, "Load balancer generated HTTP 408 errors", 'node', 'Load Balancer Node')
        print(f"\n{'─'*60}")
        print()
        print("  The client cancelled the request or failed to send a")
        print("    full request.")
        print()
        print("  ⚠️  Possible causes:")
        print("  • A network interruption or bad request construction")
        print("    (partially formed headers, content size mismatch).")
        print("  • The client closed the connection before a response")
        print("    was sent.")
        print()
        print("  💡 Recommendations:")
        print("  • Inspect the code making the request and try sending")
        print("    it directly to registered instances.")
        print("  • Verify the client is not closing the connection before")
        print("    a response is sent.")
        print("  • Use a packet capture on the client side to review")
        print("    connection handling.")
        print()
        print("  📄 Documentation:")
        print("  • CLB error messages - https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/ts-elb-error-message.html")

    if not backend_generated.empty:
        _print_section(backend_generated, "Backend target generated HTTP 408 errors", 'backend_ip', 'Backend Target')
        print(f"\n{'─'*60}")
        print()
        print("  The backend target timed out waiting for the full request.")
        print()
        print("  💡 Recommendations:")
        print("  • Review target application timeout configuration.")
        print("  • Check if the target is receiving the full request body.")
        print("  • Refer to your application vendor documentation for")
        print("    error code specific guidance.")

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back...")
