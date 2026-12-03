TITLE = "HTTP 502 Analysis"

DESCRIPTION = """Investigates HTTP 502 (Bad Gateway) errors separated by origin.
Shows ALB-generated 502s (target status -) and target-generated 502s separately,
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

    # Over time
    time_counts = df['minute'].value_counts().sort_index()
    time_idx = pd.to_datetime(time_counts.index, format='%Y-%m-%dT%H:%M')
    time_counts.index = time_idx
    full_range = pd.date_range(start=time_idx.min(), end=time_idx.max(), freq='min')
    time_counts = time_counts.reindex(full_range, fill_value=0)
    time_table = [[ts.strftime('%Y-%m-%dT%H:%M'), count] for ts, count in time_counts.items()]

    print(f"\n  Over time:\n")
    print(tabulate(time_table, headers=['Minute (UTC)', '502 Count'], tablefmt='github', showindex=False))

    # Per group (node or target)
    group_counts = df[group_col].value_counts().reset_index()
    group_counts.columns = [group_label, '502 Count']
    group_counts['%'] = (group_counts['502 Count'] / total * 100).round(1)

    print(f"\n{'─'*60}")
    print(f"\n  Per {group_label.lower()}:\n")
    print(tabulate(group_counts.values.tolist(), headers=group_counts.columns.tolist(), tablefmt='github', showindex=False))

    # Top 20 Requests
    req_vc = df['request'].value_counts()
    req_counts = req_vc.head(20).reset_index()
    req_counts.columns = ['Request', '502 Count']

    print(f"\n{'─'*60}")
    print(f"\n  Top 20 Requests (of {len(req_vc):,} distinct, {total:,} errors):\n")
    print(tabulate(req_counts.values.tolist(), headers=req_counts.columns.tolist(), tablefmt='github', showindex=False))

    # Top 20 Clients
    client_vc = df['client_ip'].value_counts()
    client_counts = client_vc.head(20).reset_index()
    client_counts.columns = ['Client IP', '502 Count']

    print(f"\n{'─'*60}")
    print(f"\n  Top 20 Clients (of {len(client_vc):,} distinct, {total:,} errors):\n")
    print(tabulate(client_counts.values.tolist(), headers=client_counts.columns.tolist(), tablefmt='github', showindex=False))


def run(log_dir, run_context=None):
    """Parse ALB access logs and investigate 502 errors."""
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
                if fields[8] != '502':
                    continue
                node = filename_node or node_ip_from_line(line) or 'unknown'
                ts = fields[1]
                minute = minute_key(ts)
                if minute is None:
                    continue
                client_ip = fields[3].rsplit(':', 1)[0]
                target_status = fields[9]
                # Preserve the full target:port. Containerised targets (ECS/EKS) can
                # share one IP across many ephemeral ports, so the IP alone is not a
                # unique target identity.
                target = fields[4]
                # Extract request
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
        print("\nNo 502 errors found in the logs.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back...")
        return

    df = pd.DataFrame(rows, columns=['minute', 'node', 'client_ip', 'request', 'target_status', 'target'])

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")

    alb_generated = df[df['target_status'] == '-']
    target_generated = df[df['target_status'] == '502']

    if not alb_generated.empty:
        _print_section(alb_generated, "Load balancer generated HTTP 502 errors", 'node', 'ALB Node')

        # Field 4 (target:port) is authoritative for target identity. The AWS-documented
        # target:port_list (field 25) and target_status_code_list (field 26) currently
        # hold a single item that matches field 4, so no list expansion / retry handling
        # is needed here:
        # https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-access-logs.html
        alb_total = len(alb_generated)
        target_counts = alb_generated['target'].value_counts().head(10).reset_index()
        target_counts.columns = ['Target:Port', '502 Count']
        target_counts['%'] = (target_counts['502 Count'] / alb_total * 100).round(1)

        print(f"\n{'─'*60}")
        print(f"\n  Top 10 target:port ({alb_total:,} ALB-generated 502):\n")
        print(tabulate(target_counts.values.tolist(), headers=target_counts.columns.tolist(), tablefmt='github', showindex=False))

        print(f"\n{'─'*60}")
        print()
        print("  ⚠️  Possible causes:")
        print("  • The ALB received a TCP RST from the target when attempting to establish a connection")
        print("  • The target closed the connection with TCP RST/FIN while the ALB had an outstanding request")
        print("  • The target response is malformed or contains invalid HTTP headers")
        print("  • The target response header exceeded 32K")
        print("  • The deregistration delay period elapsed for a request handled by a deregistering target")
        print("  • Lambda target: response body exceeds 1 MB, timeout reached, or function error/throttled")
        print("  • SSL handshake error when connecting to a target")
        print("  💡 Recommendations:")
        print("  • Refer to the troubleshooting guide and use process of elimination")
        print("  📄 Documentation:")
        print("  • ALB troubleshooting - https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-troubleshooting.html")
        print("  • Troubleshoot ALB HTTP 502 errors - https://repost.aws/knowledge-center/elb-alb-troubleshoot-502-errors")

    if not target_generated.empty:
        _print_section(target_generated, "Backend target generated HTTP 502 errors", 'target', 'Target:Port')
        print(f"\n{'─'*60}")
        print("  The backend target itself returned HTTP 502 to the load balancer.")
        print("  💡 Recommendations:")
        print("  • Check the target application's upstream dependencies and proxy configuration")
        print("  • Review target application logs for connection failures to upstream services")
        print("  • Refer to your application vendor documentation for error code specific guidance")

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back...")
