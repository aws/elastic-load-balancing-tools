TITLE = "Response Code Analysis"

DESCRIPTION = """Breaks down ELB and target status code pairs to identify error patterns.
Shows which errors originate from the ALB itself vs the backend targets,
a per-node breakdown of ALB-generated errors, and an over-time view of
ALB-generated response codes. Offers drill-down into any status code found in
the logs: a detailed dedicated HTTP analysis report where one exists, otherwise a
generic breakdown (over-time, per-node, top requests, top clients, and per-target
distribution) for codes not otherwise catered for (e.g. 404 and other
target-generated codes)."""

import gzip
import os
from collections import Counter
import pandas as pd
from tabulate import tabulate
from modules.alb_access_logs.parser import node_ip_from_filename, node_ip_from_line, minute_key


def run(log_dir, run_context=None):
    """Parse ALB access logs and display response code statistics."""
    # Stream logs into per-table Counters so memory is bounded by the number of
    # unique keys (status pairs, nodes, minutes), not the total line count.
    pair_tally = Counter()
    node_error_tally = Counter()
    minute_tally = Counter()

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        filename_node = node_ip_from_filename(filename)
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.split(' ')
                if len(fields) < 10:
                    continue
                node = filename_node or node_ip_from_line(line) or 'unknown'
                ts = fields[1]
                # A malformed timestamp gives None: the line still counts in the
                # status code tables but is left out of the over-time table.
                minute = minute_key(ts)
                elb_status = fields[8]
                target_status = fields[9]
                pair_tally[(elb_status, target_status)] += 1
                if target_status == '-':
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
        [(elb, target, n) for (elb, target), n in pair_tally.items()],
        columns=['elb_status', 'target_status', 'count'],
    ).astype({'count': 'int64'})
    total = int(pairs['count'].sum())

    pair_counts = pairs.groupby(['elb_status', 'target_status'])['count'].sum().reset_index(name='Count')
    pair_counts = pair_counts.sort_values('Count', ascending=False).reset_index(drop=True)
    pair_counts.columns = ['ELB Status Code', 'Target Status Code', 'Count']
    pair_counts['%'] = (pair_counts['Count'] / total * 100).round(1)

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")
    print(f"\n{'─'*60}")
    print(tabulate(pair_counts.values.tolist(), headers=pair_counts.columns.tolist(), tablefmt='github', showindex=False))

    print(f"\n  Interpretation Guide:")
    print("  • Target Status Code - = ALB generated the response")
    print("  • 4xx or 5xx with matching target code = target application generated the response")

    # ELB-generated errors per load balancer node
    if node_error_tally:
        alb_errors = pd.DataFrame(
            [(node, elb, n) for (node, elb), n in node_error_tally.items()],
            columns=['node', 'elb_status', 'count'],
        ).astype({'count': 'int64'})
        per_node = alb_errors.groupby(['node', 'elb_status'])['count'].sum().unstack(fill_value=0)
        per_node['Total'] = per_node.sum(axis=1)
        per_node = per_node.sort_values('Total', ascending=False)

        print(f"\n{'─'*60}")
        print(f"\n  ALB-Generated Response Codes Per Load Balancer Node:\n")
        print(tabulate(per_node, headers=['Node'] + per_node.columns.tolist(), tablefmt='github', showindex=True))

    # Over-time table for ALB-generated responses (target_status == '-')
    if minute_tally:
        alb_only = pd.DataFrame(
            [(minute, elb, n) for (minute, elb), n in minute_tally.items()],
            columns=['minute', 'elb_status', 'count'],
        ).astype({'count': 'int64'})
        pivot = alb_only.groupby(['minute', 'elb_status'])['count'].sum().unstack(fill_value=0)
        pivot.index = pd.to_datetime(pivot.index, format='%Y-%m-%dT%H:%M')
        full_range = pd.date_range(start=pivot.index.min(), end=pivot.index.max(), freq='min')
        pivot = pivot.reindex(full_range, fill_value=0)
        pivot.index = pivot.index.strftime('%Y-%m-%dT%H:%M')

        print(f"\n{'─'*60}")
        print(f"\n  ALB-Generated Response Codes Over Time (target status = -):\n")
        print(tabulate(pivot, headers=['Minute (UTC)'] + pivot.columns.tolist(), tablefmt='github', showindex=True))

    print(f"\n{'─'*60}")

    # Drill-down into HTTP error analysis modules
    analysis_modules = {
        '400': 'alb_http_400_analysis', '401': 'alb_http_401_analysis',
        '403': 'alb_http_403_analysis', '405': 'alb_http_405_analysis',
        '408': 'alb_http_408_analysis', '413': 'alb_http_413_analysis',
        '414': 'alb_http_414_analysis', '460': 'alb_http_460_analysis',
        '463': 'alb_http_463_analysis', '464': 'alb_http_464_analysis',
        '500': 'alb_http_500_analysis', '501': 'alb_http_501_analysis',
        '502': 'alb_http_502_analysis', '503': 'alb_http_503_analysis',
        '504': 'alb_http_504_analysis', '505': 'alb_http_505_analysis',
        '507': 'alb_http_507_analysis', '561': 'alb_http_561_analysis',
    }
    error_codes_present = sorted(pairs['elb_status'].unique())

    if not error_codes_present:
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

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
        mod = importlib.import_module(f"modules.alb_access_logs.{analysis_modules[code]}")
        mod.run(log_dir, run_context)
    else:
        from modules.alb_access_logs import alb_generic_code_breakdown
        alb_generic_code_breakdown.run(log_dir, code, run_context)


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
