TITLE = "HTTP 400 Analysis"

DESCRIPTION = """Investigates HTTP 400 (Bad Request) errors separated by origin.
Shows ALB-generated 400s (target status -) and target-generated 400s separately,
each with over-time breakdown, per-node distribution, top requests, and top clients."""

import gzip
import os
import pandas as pd
from tabulate import tabulate
from modules.alb_access_logs.parser import parse_line, node_ip_from_filename, node_ip_from_line, minute_key


def _print_section(df, title, group_col, group_label):
    """Print an error investigation section for a subset of data."""
    total = len(df)

    print(f"\n{'='*60}")
    print(f"  {title} ({total:,} errors)")
    print(f"{'='*60}")

    time_counts = df['minute'].value_counts().sort_index()
    time_idx = pd.to_datetime(time_counts.index, format='%Y-%m-%dT%H:%M')
    time_counts.index = time_idx
    full_range = pd.date_range(start=time_idx.min(), end=time_idx.max(), freq='min')
    time_counts = time_counts.reindex(full_range, fill_value=0)
    time_table = [[ts.strftime('%Y-%m-%dT%H:%M'), count] for ts, count in time_counts.items()]

    print(f"\n  Over time:\n")
    print(tabulate(time_table, headers=['Minute (UTC)', '400 Count'], tablefmt='github', showindex=False))

    group_counts = df[group_col].value_counts().reset_index()
    group_counts.columns = [group_label, '400 Count']
    group_counts['%'] = (group_counts['400 Count'] / total * 100).round(1)

    print(f"\n{'─'*60}")
    print(f"\n  Per {group_label.lower()}:\n")
    print(tabulate(group_counts.values.tolist(), headers=group_counts.columns.tolist(), tablefmt='github', showindex=False))

    req_vc = df['request'].value_counts()
    req_counts = req_vc.head(20).reset_index()
    req_counts.columns = ['Request', '400 Count']

    print(f"\n{'─'*60}")
    print(f"\n  Top 20 Requests (of {len(req_vc):,} distinct, {total:,} errors):\n")
    print(tabulate(req_counts.values.tolist(), headers=req_counts.columns.tolist(), tablefmt='github', showindex=False))

    client_vc = df['client_ip'].value_counts()
    client_counts = client_vc.head(20).reset_index()
    client_counts.columns = ['Client IP', '400 Count']

    print(f"\n{'─'*60}")
    print(f"\n  Top 20 Clients (of {len(client_vc):,} distinct, {total:,} errors):\n")
    print(tabulate(client_counts.values.tolist(), headers=client_counts.columns.tolist(), tablefmt='github', showindex=False))


def run(log_dir, run_context=None):
    """Parse ALB access logs and investigate 400 errors."""
    rows = []

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        filename_node = node_ip_from_filename(filename)
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = parse_line(line)
                if fields is None:
                    continue
                if fields[8] != '400':
                    continue
                node = filename_node or node_ip_from_line(line) or 'unknown'
                ts = fields[1]
                minute = minute_key(ts)
                if minute is None:
                    continue
                client_ip = fields[3].rsplit(':', 1)[0]
                target_status = fields[9]
                # Preserve the full target:port. Containerised targets (ECS/EKS) can share
                # one IP across many ephemeral ports, so the IP alone is not a unique target.
                target = fields[4]
                req_parts = fields[12].split(' ') if len(fields) > 12 else []
                if len(req_parts) >= 2:
                    method = req_parts[0]
                    url = req_parts[1]
                    if '://' in url:
                        path = '/' + url.split('/', 3)[-1] if url.count('/') > 2 else '/'
                    else:
                        path = url
                    request = f"{method} {path}"
                else:
                    request = '-'
                rows.append((minute, node, client_ip, request, target_status, target))

    if not rows:
        print("\nNo 400 errors found in the logs.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back...")
        return

    df = pd.DataFrame(rows, columns=['minute', 'node', 'client_ip', 'request', 'target_status', 'target'])

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")

    alb_generated = df[df['target_status'] == '-']
    target_generated = df[df['target_status'] == '400']

    if not alb_generated.empty:
        _print_section(alb_generated, "Load balancer generated HTTP 400 errors", 'node', 'ALB Node')
        print(f"\n{'─'*60}")
        print()
        print("  ⚠️  Possible causes:")
        print("  • The client sent a malformed request that does not meet the HTTP specification")
        print("  • The request header exceeded 16K per request line, 16K per single header, or 64K total")
        print("  • The client closed the connection before sending the full request body")
        print("  💡 Recommendations:")
        print("  • Capture the client request using a packet capture or HAR file")
        print("  • Verify the request meets HTTP specifications")
        print("  • Review headers to ensure they don't exceed stated limits")
        print("  📄 Documentation:")
        print("  • ALB troubleshooting - https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-troubleshooting.html")
        print("  • Capture a HAR file for troubleshooting - https://repost.aws/knowledge-center/support-case-browser-har-file")

    if not target_generated.empty:
        _print_section(target_generated, "Backend target generated HTTP 400 errors", 'target', 'Target:Port')
        print(f"\n{'─'*60}")
        print("  The backend target itself returned HTTP 400 (application-level validation failure).")
        print("  💡 Recommendations:")
        print("  • Review target application logs for request validation errors")
        print("  • Check what request parameters the target is rejecting")
        print("  • Refer to your application vendor documentation for error code specific guidance")

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back...")
