"""Generic ALB status-code breakdown (drill-down fallback).

This is NOT a menu-registered report. It is a generic drill-down helper invoked
from Response Code Analysis for any status code that does not have a dedicated
per-code HTTP analysis module (e.g. 404 and other target-generated codes, or any
uncommon/future code). Dedicated modules remain the preferred path for the codes
they cover, with their curated helper text; this module simply provides a
consistent breakdown for codes that are "not catered for".

For a given status code it shows, split by origin (ALB-generated where
target_status is '-', vs target-generated where target_status equals the code):
over-time (per-minute, gap-filled), per-node distribution, top requests, top
clients, and per-target distribution. No per-code helper text is printed - this
is a generic breakdown, not curated guidance.
"""

import gzip
import os
import pandas as pd
from tabulate import tabulate
from modules.alb_access_logs.parser import parse_line, node_ip_from_filename, node_ip_from_line, minute_key


def _print_section(df, title, code):
    """Print a breakdown section for one origin subset of a single status code."""
    total = len(df)
    print(f"\n{'─'*60}")
    print(f"\n  {title} ({total:,} responses)")

    # Over time (per-minute, gap-filled with zeros).
    time_counts = df['minute'].value_counts().sort_index()
    time_idx = pd.to_datetime(time_counts.index, format='%Y-%m-%dT%H:%M')
    time_counts.index = time_idx
    full_range = pd.date_range(start=time_idx.min(), end=time_idx.max(), freq='min')
    time_counts = time_counts.reindex(full_range, fill_value=0)
    time_table = [[ts.strftime('%Y-%m-%dT%H:%M'), count] for ts, count in time_counts.items()]
    print(f"\n  Over time:\n")
    print(tabulate(time_table, headers=['Minute (UTC)', f'{code} Count'], tablefmt='github', showindex=False))

    # Per ALB node.
    node_counts = df['node'].value_counts().reset_index()
    node_counts.columns = ['ALB Node', f'{code} Count']
    node_counts['%'] = (node_counts[f'{code} Count'] / total * 100).round(1)
    print(f"\n{'─'*60}")
    print(f"\n  Per ALB node:\n")
    print(tabulate(node_counts.values.tolist(), headers=node_counts.columns.tolist(), tablefmt='github', showindex=False))

    # Top 20 requests.
    req_vc = df['request'].value_counts()
    req_counts = req_vc.head(20).reset_index()
    req_counts.columns = ['Request', f'{code} Count']
    print(f"\n{'─'*60}")
    print(f"\n  Top 20 requests (of {len(req_vc):,} distinct, {total:,} responses):\n")
    print(tabulate(req_counts.values.tolist(), headers=req_counts.columns.tolist(), tablefmt='github', showindex=False))

    # Top 20 clients.
    client_vc = df['client_ip'].value_counts()
    client_counts = client_vc.head(20).reset_index()
    client_counts.columns = ['Client IP', f'{code} Count']
    print(f"\n{'─'*60}")
    print(f"\n  Top 20 clients (of {len(client_vc):,} distinct, {total:,} responses):\n")
    print(tabulate(client_counts.values.tolist(), headers=client_counts.columns.tolist(), tablefmt='github', showindex=False))

    # Per target distribution - the additional capability over the per-code
    # modules. Only meaningful when a real target handled the request; ALB-
    # generated responses often have no target ('-'), which is still shown so
    # the absence of a backend is explicit. Preserve the full target:port:
    # containerised targets (ECS/EKS) can share one IP across many ephemeral
    # ports, so the IP alone is not a unique target.
    target_counts = df['target'].value_counts().head(20).reset_index()
    target_counts.columns = ['Target:Port', f'{code} Count']
    target_counts['%'] = (target_counts[f'{code} Count'] / total * 100).round(1)
    print(f"\n{'─'*60}")
    print(f"\n  Per target:port (top 20):\n")
    print(tabulate(target_counts.values.tolist(), headers=target_counts.columns.tolist(), tablefmt='github', showindex=False))


def _parse_request(fields):
    """Extract 'METHOD /path' from the ALB quoted request field (index 12)."""
    req_parts = fields[12].split(' ') if len(fields) > 12 else []
    if len(req_parts) >= 2:
        method, url = req_parts[0], req_parts[1]
        if '://' in url:
            path = '/' + url.split('/', 3)[-1] if url.count('/') > 2 else '/'
        else:
            path = url
        return f"{method} {path}"
    return '-'


def run(log_dir, code, run_context=None):
    """Print a generic breakdown for a single ALB status code.

    Args:
        log_dir: directory of downloaded ALB access logs.
        code: the elb_status_code to break down (string, e.g. '404').
        run_context: RunContext (interactive vs scripted). None = interactive.
    """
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
                if fields[8] != code:
                    continue
                ts = fields[1]
                minute = minute_key(ts)
                if minute is None:
                    continue
                node = filename_node or node_ip_from_line(line) or 'unknown'
                rows.append((
                    minute,
                    node,
                    fields[3].rsplit(':', 1)[0],   # client_ip
                    _parse_request(fields),
                    fields[9],                 # target_status
                    # Preserve the full target:port. Containerised targets (ECS/EKS) can
                    # share one IP across many ephemeral ports, so the IP alone is not a
                    # unique target.
                    fields[4],                 # target:port
                ))

    title = f"HTTP {code} Analysis (generic breakdown)"
    print(f"\n{'='*60}")
    print(f"{title}")
    print(f"{'='*60}")
    print("\nGeneric breakdown for a status code without a dedicated analysis")
    print("module. Splits ALB-generated vs target-generated responses, each with")
    print("over-time, per-node, top requests, top clients, and per-target tables.")

    if not rows:
        print(f"\nNo HTTP {code} responses found in the logs.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back...")
        return

    df = pd.DataFrame(rows, columns=['minute', 'node', 'client_ip', 'request', 'target_status', 'target'])

    print(f"\n  Interpretation Guide:")
    print("  • Target Status Code - = ALB generated the response")
    print(f"  • Target Status Code {code} = the backend target generated the response")

    alb_generated = df[df['target_status'] == '-']
    target_generated = df[df['target_status'] == code]
    other = df[(df['target_status'] != '-') & (df['target_status'] != code)]

    if not alb_generated.empty:
        _print_section(alb_generated, f"Load balancer generated HTTP {code}", code)
    if not target_generated.empty:
        _print_section(target_generated, f"Backend target generated HTTP {code}", code)
    # Rare: elb_status == code but target_status is a different non-'-' value.
    if not other.empty:
        _print_section(other, f"HTTP {code} with differing target status", code)

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back...")
