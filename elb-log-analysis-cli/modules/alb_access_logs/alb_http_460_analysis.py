TITLE = "HTTP 460 Analysis"

DESCRIPTION = """Investigates HTTP 460 (Client Closed Connection) errors.
Shows over-time breakdown, per-node distribution, top requests, and top clients."""

import gzip
import os
import pandas as pd
from tabulate import tabulate
from modules.alb_access_logs.parser import parse_line, node_ip_from_filename, node_ip_from_line, minute_key


def run(log_dir, run_context=None):
    """Parse ALB access logs and investigate 460 errors."""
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
                if fields[8] != '460':
                    continue
                node = filename_node or node_ip_from_line(line) or 'unknown'
                ts = fields[1]
                minute = minute_key(ts)
                if minute is None:
                    continue
                client_ip = fields[3].rsplit(':', 1)[0]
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
                rows.append((minute, node, client_ip, request))

    if not rows:
        print("\nNo 460 errors found in the logs.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back...")
        return

    df = pd.DataFrame(rows, columns=['minute', 'node', 'client_ip', 'request'])
    total = len(df)

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")
    print(f"\n{'─'*60}")

    # Over time
    time_counts = df['minute'].value_counts().sort_index()
    time_idx = pd.to_datetime(time_counts.index, format='%Y-%m-%dT%H:%M')
    time_counts.index = time_idx
    full_range = pd.date_range(start=time_idx.min(), end=time_idx.max(), freq='min')
    time_counts = time_counts.reindex(full_range, fill_value=0)
    time_table = [[ts.strftime('%Y-%m-%dT%H:%M'), count] for ts, count in time_counts.items()]

    print(f"\n  Over time:\n")
    print(tabulate(time_table, headers=['Minute (UTC)', '460 Count'], tablefmt='github', showindex=False))

    # Per node
    node_counts = df['node'].value_counts().reset_index()
    node_counts.columns = ['ALB Node', '460 Count']
    node_counts['%'] = (node_counts['460 Count'] / total * 100).round(1)

    print(f"\n{'─'*60}")
    print(f"\n  Per ALB node:\n")
    print(tabulate(node_counts.values.tolist(), headers=node_counts.columns.tolist(), tablefmt='github', showindex=False))

    # Top requests
    req_vc = df['request'].value_counts()
    req_counts = req_vc.head(20).reset_index()
    req_counts.columns = ['Request', '460 Count']

    print(f"\n{'─'*60}")
    print(f"\n  Top 20 Requests (of {len(req_vc):,} distinct, {total:,} errors):\n")
    print(tabulate(req_counts.values.tolist(), headers=req_counts.columns.tolist(), tablefmt='github', showindex=False))

    # Top clients
    client_vc = df['client_ip'].value_counts()
    client_counts = client_vc.head(20).reset_index()
    client_counts.columns = ['Client IP', '460 Count']

    print(f"\n{'─'*60}")
    print(f"\n  Top 20 Clients (of {len(client_vc):,} distinct, {total:,} errors):\n")
    print(tabulate(client_counts.values.tolist(), headers=client_counts.columns.tolist(), tablefmt='github', showindex=False))

    print(f"\n{'─'*60}")
    print()
    print("  ⚠️  Possible causes:")
    print("  • The client closed the connection before the idle timeout period elapsed")
    print("  • Often caused by client-side request timeouts when there is a slowdown in processing")
    print("  💡 Recommendations:")
    print("  • Check for elevated request_processing_time or target_processing_time in the access logs")
    print("  • The delta between request_creation_time and time fields indicates how long clients waited")
    print("  • If upstream application is slow, root cause using available telemetry")
    print("  • If requests legitimately take long, increase the client request timeout")
    print("  • If caused by sudden traffic influx, consider ALB prewarming")
    print("  📄 Documentation:")
    print("  • ALB troubleshooting - https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-troubleshooting.html")
    print("  • Fix high latency on ALB - https://repost.aws/knowledge-center/elb-fix-high-latency-on-alb")

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back...")
