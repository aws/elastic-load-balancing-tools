TITLE = "Failure Rate Over Time"

DESCRIPTION = """Shows health check failure counts per ALB node over time, then pass/fail
counts and failure rate per minute per target group. Offers drill-down to a specific
target with failure reason counts, pass/fail over time, and helper text. Gaps are
filled with zeros to highlight periods with no health check activity."""

import gzip
import os
from collections import Counter
import pandas as pd
from tabulate import tabulate
from modules.alb_health_check_logs.parser import node_ip_from_filename, node_ip_from_line, minute_key

REASON_HELPER = {
    'TimedOut': {
        'cause': 'Health check timed out - the TCP connection attempt or\n'
                 '     the wait for the target response exceeded the\n'
                 '     configured timeout.',
        'recommendation': 'Increase the health check timeout, verify security\n'
                          '     groups and network ACLs allow health check\n'
                          '     traffic, confirm the target is listening on\n'
                          '     the configured port, and check target\n'
                          '     responsiveness / resource exhaustion.',
    },
    'ConnectionReset': {
        'cause': 'Connection to the target was reset unexpectedly.',
        'recommendation': 'Check if the target application is crashing or\n'
                          '     restarting, verify connection limits are not\n'
                          '     exceeded, and review target application logs.',
    },
    'ResponseCodeMismatch': {
        'cause': 'HTTP status code returned by the target did not match\n'
                 '     the configured expected status code.',
        'recommendation': 'Verify the health check path returns the expected\n'
                          '     status code, check application routing, and\n'
                          '     confirm the target is fully initialized.',
    },
    'ResponseStringMismatch': {
        'cause': 'Response body did not contain the string configured\n'
                 '     in the health check settings.',
        'recommendation': 'Verify the health check path returns the expected\n'
                          '     response body, check for partial responses or\n'
                          '     error pages being served instead.',
    },
    'InternalError': {
        'cause': 'Internal load balancer error.',
        'recommendation': 'This is an ALB-side issue. If persistent, check\n'
                          '     AWS Health Dashboard or contact AWS Support.',
    },
    'TargetError': {
        'cause': 'Target returned a 5xx error code in response to the\n'
                 '     health check request.',
        'recommendation': 'Investigate application errors on the target,\n'
                          '     check application logs, and verify backend\n'
                          '     dependencies are healthy.',
    },
    'GRPCStatusHeaderEmpty': {
        'cause': 'gRPC target response has a grpc-status header without\n'
                 '     a value.',
        'recommendation': 'Verify the gRPC service implementation returns a\n'
                          '     valid grpc-status in all responses.',
    },
    'GRPCUnexpectedStatus': {
        'cause': 'gRPC target responded with an unexpected grpc-status\n'
                 '     value.',
        'recommendation': 'Check the expected gRPC status code configured in\n'
                          '     the target group health check and verify the\n'
                          '     service returns the correct status.',
    },
}


def run(log_dir, run_context=None):
    """Parse ALB health check logs and display failure rate over time."""
    # Stream logs into Counters so memory is bounded by the number of unique
    # keys (targets, groups, minutes, statuses, reasons), not the line count.
    # Counter keeps first-seen order, so the stable rankings below break count
    # ties exactly as value_counts on the raw rows would.
    status_tally = Counter()       # (target, target_group, minute, status)
    node_fail_tally = Counter()    # (minute, node) for FAIL checks
    reason_tally = Counter()       # (target, target_group, reason) for FAIL checks
    rcm_status_tally = Counter()   # (target, target_group, status_code) for ResponseCodeMismatch

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        filename_node = node_ip_from_filename(filename)
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.strip().split(' ')
                if len(fields) < 8:
                    continue
                node = filename_node or node_ip_from_line(line) or 'unknown'
                minute = minute_key(fields[1])
                status = fields[5]
                target = fields[3]
                target_group = fields[4]
                status_tally[(target, target_group, minute, status)] += 1
                if status == 'FAIL':
                    node_fail_tally[(minute, node)] += 1
                    reason_tally[(target, target_group, fields[7])] += 1
                    if fields[7] == 'ResponseCodeMismatch':
                        rcm_status_tally[(target, target_group, fields[6])] += 1

    if not status_tally:
        print("\nNo health check entries found in log files.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    df = pd.DataFrame(
        [(target, tg, minute, status, n) for (target, tg, minute, status), n in status_tally.items()],
        columns=['target', 'target_group', 'timestamp', 'status', 'count'],
    ).astype({'count': 'int64'})
    df['timestamp'] = pd.to_datetime(df['timestamp'], format='%Y-%m-%dT%H:%M', errors='coerce')
    reasons = pd.DataFrame(
        [(target, tg, reason, n) for (target, tg, reason), n in reason_tally.items()],
        columns=['target', 'target_group', 'reason', 'count'],
    ).astype({'count': 'int64'})
    rcm_codes = pd.DataFrame(
        [(target, tg, code, n) for (target, tg, code), n in rcm_status_tally.items()],
        columns=['target', 'target_group', 'status_code', 'count'],
    ).astype({'count': 'int64'})
    # Lines with a malformed timestamp (NaT) still count in the drill-down failure
    # reason tables but are left out of every over-time table, so no NaT label can
    # reach a reindexed index.
    timed = df.dropna(subset=['timestamp'])

    # Full time range for gap-filling
    if timed.empty:
        full_range = pd.DatetimeIndex([])
    else:
        full_range = pd.date_range(timed['timestamp'].min(), timed['timestamp'].max(), freq='min')

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")

    # Failures per ALB node over time
    failures = pd.DataFrame(
        [(minute, node, n) for (minute, node), n in node_fail_tally.items()],
        columns=['timestamp', 'node', 'count'],
    ).astype({'count': 'int64'})
    failures['timestamp'] = pd.to_datetime(failures['timestamp'], format='%Y-%m-%dT%H:%M', errors='coerce')
    failures = failures.dropna(subset=['timestamp'])
    if not failures.empty:
        node_pivot = failures.groupby(['timestamp', 'node'])['count'].sum().unstack(fill_value=0)
        node_pivot = node_pivot.reindex(full_range, fill_value=0)
        node_pivot.index = node_pivot.index.strftime('%Y-%m-%dT%H:%M')
        node_pivot.index.name = 'Time (UTC)'

        print(f"\n{'─'*60}")
        print(f"\n  Healthcheck Failures by ALB Node Over Time:\n")
        print("  Columns represent ALB node IPs; values are failure counts per minute.\n")
        print("  📝 If cross-zone load balancing is enabled at the target group level,")
        print("     expect similar counts per node unless new nodes were introduced")
        print("     during the logging period due to scaling or replacement activity.\n")
        if len(node_pivot.columns) > 7:
            cols = list(node_pivot.columns)
            for i in range(0, len(cols), 7):
                chunk = node_pivot[cols[i:i+7]]
                if i > 0:
                    print()
                print(tabulate(chunk, headers=['Time (UTC)'] + chunk.columns.tolist(), tablefmt='github', showindex=True))
        else:
            print(tabulate(node_pivot, headers=['Time (UTC)'] + node_pivot.columns.tolist(), tablefmt='github', showindex=True))

    # Per target group
    for tg in sorted(df['target_group'].unique()):
        tg_df = df[df['target_group'] == tg]
        tg_grouped = tg_df.dropna(subset=['timestamp']).groupby(['timestamp', 'status'])['count'].sum().unstack(fill_value=0)
        for col in ['PASS', 'FAIL']:
            if col not in tg_grouped.columns:
                tg_grouped[col] = 0
        tg_grouped = tg_grouped.reindex(full_range, fill_value=0)
        tg_grouped['Total'] = tg_grouped['PASS'] + tg_grouped['FAIL']
        tg_grouped['Failure %'] = (tg_grouped['FAIL'] / tg_grouped['Total'] * 100).round(1).fillna(0)
        tg_table = tg_grouped[['PASS', 'FAIL', 'Total', 'Failure %']].reset_index()
        tg_table.columns = ['Time (UTC)', 'Pass', 'Fail', 'Total', 'Failure %']
        tg_table['Time (UTC)'] = tg_table['Time (UTC)'].dt.strftime('%Y-%m-%dT%H:%M')

        print(f"\n{'─'*60}")
        print(f"\n  Target Group: {tg}\n")
        print(tabulate(tg_table, headers='keys', tablefmt='github', showindex=False))

    print(f"\n{'─'*60}")

    # Non-interactive drill-down: render one named target, or every target
    # present in the data. The interactive prompt below is unchanged.
    if run_context is not None and not run_context.interactive:
        targets = [run_context.drill_down] if run_context.drill_down else sorted(df['target'].unique())
        for target_input in targets:
            if not _render_target(df, reasons, rcm_codes, target_input, full_range):
                print(f"  No data found for target: {target_input}")
        return

    while True:
        target_input = input("\n🔍 Enter a target to drill down (e.g. 172.31.40.5:80), or press Enter to go back: ").strip()
        if not target_input:
            return
        if not _render_target(df, reasons, rcm_codes, target_input, full_range):
            print(f"  No data found for target: {target_input}")
            continue


def _ranked(data, column):
    """Count per value of column, highest first, the same way value_counts does."""
    return data.groupby(column, sort=False)['count'].sum().sort_values(ascending=False, kind='stable')


def _render_target(df, reasons, rcm_codes, target_input, full_range):
    """Render the per-target drill-down: failure reason counts, ResponseCodeMismatch
    status codes, pass/fail over time, and dynamic helper text. Returns False when
    the target has no data so callers can report it. No interactive prompts here.

    df holds check counts per (target, target_group, timestamp, status); reasons and
    rcm_codes hold FAIL counts per reason and per ResponseCodeMismatch status code.
    """
    target_df = df[df['target'] == target_input]
    if target_df.empty:
        return False
    target_reasons = reasons[reasons['target'] == target_input]

    for tg in sorted(target_df['target_group'].unique()):
        tg_target_df = target_df[target_df['target_group'] == tg]

        # Failure reason counts
        tg_failures = target_reasons[target_reasons['target_group'] == tg]
        print(f"\n{'─'*60}")
        print(f"\n  Target Group: {tg} | Target: {target_input}\n")
        if not tg_failures.empty:
            reason_counts = _ranked(tg_failures, 'reason').reset_index()
            reason_counts.columns = ['Reason Code', 'Count']
            print(tabulate(reason_counts, headers='keys', tablefmt='github', showindex=False))

            # Status codes for ResponseCodeMismatch
            rcm = rcm_codes[(rcm_codes['target'] == target_input) & (rcm_codes['target_group'] == tg)]
            if not rcm.empty:
                print(f"\n  Target-Generated Status Codes (ResponseCodeMismatch):\n")
                by_status = _ranked(rcm, 'status_code').reset_index()
                by_status.columns = ['Status Code', 'Count']
                print(tabulate(by_status, headers='keys', tablefmt='github', showindex=False))

            print()

        # Pass/fail over time
        tg_grouped = tg_target_df.dropna(subset=['timestamp']).groupby(['timestamp', 'status'])['count'].sum().unstack(fill_value=0)
        for col in ['PASS', 'FAIL']:
            if col not in tg_grouped.columns:
                tg_grouped[col] = 0
        tg_grouped = tg_grouped.reindex(full_range, fill_value=0)
        tg_grouped['Total'] = tg_grouped['PASS'] + tg_grouped['FAIL']
        tg_grouped['Failure %'] = (tg_grouped['FAIL'] / tg_grouped['Total'] * 100).round(1).fillna(0)
        tg_table2 = tg_grouped[['PASS', 'FAIL', 'Total', 'Failure %']].reset_index()
        tg_table2.columns = ['Time (UTC)', 'Pass', 'Fail', 'Total', 'Failure %']
        tg_table2['Time (UTC)'] = tg_table2['Time (UTC)'].dt.strftime('%Y-%m-%dT%H:%M')
        print(tabulate(tg_table2, headers='keys', tablefmt='github', showindex=False))

    # Dynamic helper text based on reason codes present
    all_reasons = target_reasons['reason'].unique()
    relevant = [r for r in all_reasons if r in REASON_HELPER]
    if relevant:
        print(f"\n{'─'*60}")
        print()
        for reason in sorted(relevant):
            info = REASON_HELPER[reason]
            print(f"  ⚠️ {reason}:")
            print(f"     {info['cause']}")
            print(f"  💡 Recommendation:")
            print(f"     {info['recommendation']}")
            print()
        print("  📄 Documentation:")
        print("  • ALB health check logs - https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-health-check-logs.html")
        print("  • Troubleshoot failing health checks - https://repost.aws/knowledge-center/elb-fix-failing-health-checks-alb")
    return True
