"""Generic CLB status-code breakdown (drill-down fallback).

This is NOT a menu-registered report. It is a generic drill-down helper invoked
from Response Code Analysis for any status code that does not have a dedicated
per-code HTTP analysis module (e.g. 404 and other backend-generated codes, or any
uncommon/future code). Dedicated modules remain the preferred path for the codes
they cover, with their curated helper text; this module simply provides a
consistent breakdown for codes that are "not catered for".

For a given status code it shows, split by origin (ELB-generated where
backend_status is '0', vs backend-generated where backend_status equals the code):
over-time (per-minute, gap-filled), per-node distribution, top requests, top
clients, and per-backend distribution. No per-code helper text is printed - this
is a generic breakdown, not curated guidance.
"""

import os
import re
import pandas as pd
from tabulate import tabulate

from modules.parser_common import minute_key

REQUEST_RE = re.compile(r'"(\S+) (\S+) \S+"')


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

    # Per CLB node.
    node_counts = df['node'].value_counts().reset_index()
    node_counts.columns = ['CLB Node', f'{code} Count']
    node_counts['%'] = (node_counts[f'{code} Count'] / total * 100).round(1)
    print(f"\n{'─'*60}")
    print(f"\n  Per CLB node:\n")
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

    # Per backend distribution - the additional capability over the per-code
    # modules. ELB-generated responses often have no backend ('-'), which is
    # still shown so the absence of a backend is explicit.
    backend_counts = df['backend_ip'].value_counts().head(20).reset_index()
    backend_counts.columns = ['Backend', f'{code} Count']
    backend_counts['%'] = (backend_counts[f'{code} Count'] / total * 100).round(1)
    print(f"\n{'─'*60}")
    print(f"\n  Per backend (top 20):\n")
    print(tabulate(backend_counts.values.tolist(), headers=backend_counts.columns.tolist(), tablefmt='github', showindex=False))


def run(log_dir, code, run_context=None):
    """Print a generic breakdown for a single CLB status code.

    Args:
        log_dir: directory of downloaded CLB access logs.
        code: the elb_status_code to break down (string, e.g. '404').
        run_context: RunContext (interactive vs scripted). None = interactive.
    """
    rows = []
    for filename in os.listdir(log_dir):
        if not filename.endswith('.log'):
            continue
        # CLB filenames: <account>_elasticloadbalancing_<region>_<lb>_<end-time>_<node-ip>_<random>.log
        parts = filename.rsplit('.', 1)[0].split('_')
        node = parts[-2] if len(parts) >= 6 else 'unknown'

        with open(os.path.join(log_dir, filename), 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.split(' ')
                if len(fields) < 12:
                    continue
                if fields[7] != code:
                    continue
                ts = fields[0]
                minute = minute_key(ts)
                if minute is None:
                    continue
                match = REQUEST_RE.search(line)
                if match:
                    url = match.group(2)
                    if '://' in url:
                        path = '/' + url.split('/', 3)[-1] if url.count('/') > 2 else '/'
                    else:
                        path = url
                    request = f"{match.group(1)} {path}"
                else:
                    request = '-'
                rows.append((
                    minute,
                    node,
                    fields[2].rsplit(':', 1)[0],   # client_ip
                    request,
                    fields[8],                 # backend_status
                    fields[3].rsplit(':', 1)[0],   # backend_ip
                ))

    title = f"HTTP {code} Analysis (generic breakdown)"
    print(f"\n{'='*60}")
    print(f"{title}")
    print(f"{'='*60}")
    print("\nGeneric breakdown for a status code without a dedicated analysis")
    print("module. Splits ELB-generated vs backend-generated responses, each with")
    print("over-time, per-node, top requests, top clients, and per-backend tables.")

    if not rows:
        print(f"\nNo HTTP {code} responses found in the logs.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back...")
        return

    df = pd.DataFrame(rows, columns=['minute', 'node', 'client_ip', 'request', 'backend_status', 'backend_ip'])

    print(f"\n  Interpretation Guide:")
    print("  • Backend Status Code 0 = ELB generated the response")
    print(f"  • Backend Status Code {code} = the backend application generated the response")

    elb_generated = df[df['backend_status'] == '0']
    backend_generated = df[df['backend_status'] == code]
    other = df[(df['backend_status'] != '0') & (df['backend_status'] != code)]

    if not elb_generated.empty:
        _print_section(elb_generated, f"Load balancer generated HTTP {code}", code)
    if not backend_generated.empty:
        _print_section(backend_generated, f"Backend generated HTTP {code}", code)
    if not other.empty:
        _print_section(other, f"HTTP {code} with differing backend status", code)

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back...")
