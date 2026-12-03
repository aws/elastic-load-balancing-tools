TITLE = "HTTP 504 Analysis"

DESCRIPTION = """Investigates HTTP 504 (Gateway Timeout) errors separated by origin.
Shows ELB-generated 504s (backend status 0) and backend-generated 504s separately,
each with over-time breakdown, per-node distribution, top URLs, and top clients."""

import os
import re
import pandas as pd
from tabulate import tabulate

from modules.parser_common import minute_key

REQUEST_RE = re.compile(r'"(\S+) (\S+) \S+"')


def _print_section(df, title, group_col, group_label):
    """Print a 504 investigation section for a subset of data."""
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
    print(tabulate(time_table, headers=['Minute (UTC)', '504 Count'], tablefmt='github', showindex=False))

    # Per group (node or backend)
    group_counts = df[group_col].value_counts().reset_index()
    group_counts.columns = [group_label, '504 Count']
    group_counts['%'] = (group_counts['504 Count'] / total * 100).round(1)

    print(f"\n{'─'*60}")
    print(f"\n  Per {group_label.lower()}:\n")
    print(tabulate(group_counts.values.tolist(), headers=group_counts.columns.tolist(), tablefmt='github', showindex=False))

    # Top URLs
    url_vc = df['request'].value_counts()
    url_counts = url_vc.head(20).reset_index()
    url_counts.columns = ['Request', '504 Count']

    print(f"\n{'─'*60}")
    print(f"\n  Top 20 Requests (of {len(url_vc):,} distinct, {total:,} errors):\n")
    print(tabulate(url_counts.values.tolist(), headers=url_counts.columns.tolist(), tablefmt='github', showindex=False))

    # Top clients
    client_vc = df['client_ip'].value_counts()
    client_counts = client_vc.head(20).reset_index()
    client_counts.columns = ['Client IP', '504 Count']

    print(f"\n{'─'*60}")
    print(f"\n  Top 20 Clients (of {len(client_vc):,} distinct, {total:,} errors):\n")
    print(tabulate(client_counts.values.tolist(), headers=client_counts.columns.tolist(), tablefmt='github', showindex=False))


def run(log_dir, run_context=None):
    """Parse CLB access logs and investigate 504 errors."""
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
                if fields[7] != '504':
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
        print("\nNo 504 errors found in the logs.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back...")
        return

    df = pd.DataFrame(rows, columns=['minute', 'node', 'client_ip', 'request', 'backend_status', 'backend_ip'])

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")

    elb_generated = df[df['backend_status'] == '0']
    backend_generated = df[df['backend_status'] == '504']

    if not elb_generated.empty:
        _print_section(elb_generated, "Load balancer generated HTTP 504 errors", 'node', 'Load Balancer Node')
        print(f"\n{'─'*60}")
        print()
        print("  The CLB closed the connection because the request did not")
        print("    complete within the idle timeout period.")
        print()
        print("  ⚠️  Possible causes:")
        print("  • The application takes longer to respond than the configured")
        print("    idle timeout (default 60s).")
        print("  • Registered instances closing the connection to the CLB")
        print("    before the idle timeout.")
        print()
        print("  💡 Recommendations:")
        print("  • Check upstream dependency components (database, APIs) that")
        print("    slow requests may rely on.")
        print("  • Consider increasing the CLB idle timeout if backends")
        print("    legitimately need more time.")
        print("  • Enable HTTP keepalives on backend; ensure keepalive")
        print("    timeout > CLB idle timeout.")
        print("  • Use a packet capture on the target side to identify")
        print("    RST/FIN responses.")
        print()
        print("  📄 Documentation:")
        print("  • CLB error messages - https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/ts-elb-error-message.html")
        print("  • CLB idle timeout configuration - https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/config-idle-timeout.html")
        print("  • Troubleshoot CLB HTTP 504 errors - https://repost.aws/knowledge-center/504-error-classic")
        print("  • Troubleshoot ELB latency - https://repost.aws/knowledge-center/elb-latency-troubleshooting")

    if not backend_generated.empty:
        _print_section(backend_generated, "Backend target generated HTTP 504 errors", 'backend_ip', 'Backend Target')
        print(f"\n{'─'*60}")
        print()
        print("  The backend target itself returned HTTP 504 (e.g., upstream")
        print("    timeout within the application).")
        print()
        print("  💡 Recommendations:")
        print("  • Check the target application's upstream dependencies")
        print("    for timeouts.")
        print("  • Review target application logs for timeout errors to")
        print("    upstream services.")
        print("  • Refer to your application vendor documentation for")
        print("    error code specific guidance.")

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back...")
