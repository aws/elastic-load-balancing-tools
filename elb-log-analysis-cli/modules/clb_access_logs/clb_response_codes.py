TITLE = "Response Code Analysis"

DESCRIPTION = """Breaks down ELB and backend status code pairs to identify error patterns.
Shows which errors originate from the ELB itself vs the backend targets,
a per-node breakdown of ELB-generated errors, and an over-time view of
ELB-generated response codes. Offers drill-down into any status code found in
the logs: a detailed dedicated HTTP analysis report where one exists, otherwise a
generic breakdown (over-time, per-node, top requests, top clients, and per-backend
distribution) for codes not otherwise catered for (e.g. 404 and other
backend-generated codes)."""

import os
from collections import Counter
import pandas as pd
from tabulate import tabulate

from modules.parser_common import minute_key


def run(log_dir, run_context=None):
    """Parse CLB access logs and display response code analysis."""
    # Stream logs into per-table Counters so memory is bounded by the number of
    # unique keys (status pairs, nodes, minutes), not the total line count.
    pair_tally = Counter()
    node_error_tally = Counter()
    minute_tally = Counter()

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log'):
            continue
        # CLB log filenames: <account>_elasticloadbalancing_<region>_<lb-name>_<end-time>_<node-ip>_<random>.log
        parts = filename.rsplit('.', 1)[0].split('_')
        node = parts[-2] if len(parts) >= 6 else 'unknown'

        with open(os.path.join(log_dir, filename), 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.split(' ')
                if len(fields) < 9:
                    continue
                ts = fields[0]
                # A malformed timestamp gives None: the line still counts in the
                # status code tables but is left out of the over-time table.
                minute = minute_key(ts)
                elb_status = fields[7]
                backend_status = fields[8]
                pair_tally[(elb_status, backend_status)] += 1
                if backend_status == '0':
                    if elb_status.startswith(('4', '5')):
                        node_error_tally[(node, elb_status)] += 1
                    if minute is not None:
                        minute_tally[(minute, elb_status)] += 1

    if not pair_tally:
        print("\nNo valid log entries found.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    pairs = pd.DataFrame(
        [(elb, backend, n) for (elb, backend), n in pair_tally.items()],
        columns=['elb_status', 'backend_status', 'count'],
    ).astype({'count': 'int64'})
    total = int(pairs['count'].sum())

    pair_counts = pairs.groupby(['elb_status', 'backend_status'])['count'].sum().reset_index(name='Count')
    pair_counts = pair_counts.sort_values('Count', ascending=False).reset_index(drop=True)
    pair_counts.columns = ['ELB Status Code', 'Backend Status Code', 'Count']
    pair_counts['%'] = (pair_counts['Count'] / total * 100).round(1)

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")
    print(f"\n{'─'*60}")
    print(tabulate(pair_counts.values.tolist(), headers=pair_counts.columns.tolist(), tablefmt='github', showindex=False))

    print(f"\n  Interpretation Guide:")
    print("  • Backend Status Code 0 = ELB generated the response")
    print("  • 4xx or 5xx with matching backend code = backend application generated the response")

    # ELB-generated errors per load balancer node
    if node_error_tally:
        elb_errors = pd.DataFrame(
            [(node, elb, n) for (node, elb), n in node_error_tally.items()],
            columns=['node', 'elb_status', 'count'],
        ).astype({'count': 'int64'})
        per_node = elb_errors.groupby(['node', 'elb_status'])['count'].sum().unstack(fill_value=0)
        per_node['Total'] = per_node.sum(axis=1)
        per_node = per_node.sort_values('Total', ascending=False)

        print(f"\n{'─'*60}")
        print(f"\n  ELB-Generated Response Codes Per Load Balancer Node:\n")
        print(tabulate(per_node, headers=['Node'] + per_node.columns.tolist(), tablefmt='github', showindex=True))

    # Over-time table for ELB-generated responses (backend_status == '0')
    if minute_tally:
        elb_only = pd.DataFrame(
            [(minute, elb, n) for (minute, elb), n in minute_tally.items()],
            columns=['minute', 'elb_status', 'count'],
        ).astype({'count': 'int64'})
        pivot = elb_only.groupby(['minute', 'elb_status'])['count'].sum().unstack(fill_value=0)
        pivot.index = pd.to_datetime(pivot.index, format='%Y-%m-%dT%H:%M')
        full_range = pd.date_range(start=pivot.index.min(), end=pivot.index.max(), freq='min')
        pivot = pivot.reindex(full_range, fill_value=0)
        pivot.index = pivot.index.strftime('%Y-%m-%dT%H:%M')

        print(f"\n{'─'*60}")
        print(f"\n  ELB-Generated Response Codes Over Time (backend status = 0):\n")
        print(tabulate(pivot, headers=['Minute (UTC)'] + pivot.columns.tolist(), tablefmt='github', showindex=True))

    print(f"\n{'─'*60}")

    # Drill-down into HTTP error analysis modules
    analysis_modules = {
        '400': 'clb_http_400_analysis', '405': 'clb_http_405_analysis',
        '408': 'clb_http_408_analysis', '502': 'clb_http_502_analysis',
        '503': 'clb_http_503_analysis', '504': 'clb_http_504_analysis',
    }
    error_codes_present = sorted(pairs['elb_status'].unique())

    if not error_codes_present:
        print()
        print("  📄 Documentation:")
        print("  • CLB error messages - https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/ts-elb-error-message.html")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    print()
    print("  📄 Documentation:")
    print("  • CLB error messages - https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/ts-elb-error-message.html")

    # Non-interactive drill-down: run one named status code, or every code
    # present in the data. The interactive menu below is left unchanged.
    if run_context is not None and not run_context.interactive:
        _run_drilldowns(log_dir, error_codes_present, analysis_modules, run_context)
        return

    while True:
        print(f"\n 💡 Available response code analysis reports:")
        print()
        for i, code in enumerate(error_codes_present, 1):
            label = "" if code in analysis_modules else " (generic breakdown)"
            print(f"  {i}. HTTP {code} Analysis{label}")

        choice = input("\n🔍 Select a report number to drill down, or press Enter to go back: ").strip()
        if not choice:
            return

        if choice.isdigit() and 1 <= int(choice) <= len(error_codes_present):
            code = error_codes_present[int(choice) - 1]
            _drill_down_code(log_dir, code, analysis_modules, run_context)
        else:
            print("Invalid selection.")


def _drill_down_code(log_dir, code, analysis_modules, run_context):
    """Route a single status code to its dedicated module, or the generic
    breakdown when no dedicated module exists for that code."""
    import importlib
    if code in analysis_modules:
        mod = importlib.import_module(f"modules.clb_access_logs.{analysis_modules[code]}")
        mod.run(log_dir, run_context)
    else:
        from modules.clb_access_logs import clb_generic_code_breakdown
        clb_generic_code_breakdown.run(log_dir, code, run_context)


def _run_drilldowns(log_dir, error_codes_present, analysis_modules, run_context):
    """Run status-code drill-downs with no interactive prompts.

    Drill-down targets are derived from the data already computed by run():
    a single named status code when run_context.drill_down is set, otherwise
    every 4xx and 5xx code present in the logs. Successful (2xx) and redirect
    (3xx) codes are skipped by default because breaking down normal traffic is
    rarely useful and, at ~85% of requests, would dominate the output; they
    can still be named explicitly (e.g. --drill-down 200). Each code routes to
    its dedicated HTTP analysis module, or the generic breakdown when none
    exists.
    """
    if run_context.drill_down is not None:
        codes = [run_context.drill_down]
    else:
        codes = [c for c in error_codes_present if c[:1] in ('4', '5')]
    for code in codes:
        _drill_down_code(log_dir, code, analysis_modules, run_context)
