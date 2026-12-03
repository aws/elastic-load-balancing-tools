TITLE = "Failure Summary"

DESCRIPTION = """Summarises health check failures by ALB node, target, target group, and
reason code. Shows target-generated status codes for ResponseCodeMismatch failures.
Includes dynamic helper text with causes and recommendations for each failure
reason found in the logs."""

import gzip
import os
from collections import Counter
import pandas as pd
from tabulate import tabulate
from modules.alb_health_check_logs.parser import node_ip_from_filename, node_ip_from_line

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


def _ranked(counter):
    """Rank a Counter by count, highest first, the same way value_counts does.

    Counter keeps first-seen order and the sort is stable, so count ties keep
    the order value_counts on the raw rows would give them.
    """
    return pd.Series(counter, dtype='int64').sort_values(ascending=False, kind='stable')


def run(log_dir, run_context=None):
    """Parse ALB health check logs and display failure summary."""
    # Stream failures into per-table Counters so memory is bounded by the
    # number of unique keys (nodes, targets, groups, reasons), not line count.
    node_tally = Counter()
    target_tally = Counter()
    group_tally = Counter()
    reason_tally = Counter()
    rcm_status_tally = Counter()

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        filename_node = node_ip_from_filename(filename)
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.strip().split(' ')
                if len(fields) < 8:
                    continue
                if fields[5] != 'FAIL':
                    continue
                node = filename_node or node_ip_from_line(line) or 'unknown'
                node_tally[node] += 1
                target_tally[fields[3]] += 1
                group_tally[fields[4]] += 1
                reason_tally[fields[7]] += 1
                if fields[7] == 'ResponseCodeMismatch':
                    rcm_status_tally[fields[6]] += 1

    if not reason_tally:
        print("\nNo health check failures found in log files.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")

    # Failures by ALB node
    print(f"\n{'─'*60}")
    print(f"\n  Failures by ALB Node:\n")
    print("  📝 If cross-zone load balancing is enabled at the target group level,")
    print("     expect similar counts per node unless new nodes were introduced")
    print("     during the logging period due to scaling or replacement activity.\n")
    by_node = _ranked(node_tally).reset_index()
    by_node.columns = ['Node', 'Failures']
    print(tabulate(by_node, headers='keys', tablefmt='github', showindex=False))

    # Failures by target
    print(f"\n{'─'*60}")
    print(f"\n  Failures by Target:\n")
    by_target = _ranked(target_tally).reset_index()
    by_target.columns = ['Target', 'Failures']
    print(tabulate(by_target, headers='keys', tablefmt='github', showindex=False))

    # Failures by target group
    print(f"\n{'─'*60}")
    print(f"\n  Failures by Target Group:\n")
    by_group = _ranked(group_tally).reset_index()
    by_group.columns = ['Target Group', 'Failures']
    print(tabulate(by_group, headers='keys', tablefmt='github', showindex=False))

    # Failures by reason
    print(f"\n{'─'*60}")
    print(f"\n  Failures by Reason Code:\n")
    by_reason = _ranked(reason_tally).reset_index()
    by_reason.columns = ['Reason Code', 'Failures']
    print(tabulate(by_reason, headers='keys', tablefmt='github', showindex=False))

    # Status codes for ResponseCodeMismatch failures
    if rcm_status_tally:
        print(f"\n{'─'*60}")
        print(f"\n  Target-Generated Status Codes (ResponseCodeMismatch):\n")
        by_status = _ranked(rcm_status_tally).reset_index()
        by_status.columns = ['Status Code', 'Count']
        print(tabulate(by_status, headers='keys', tablefmt='github', showindex=False))

    # Dynamic helper text based on reason codes present
    relevant = [r for r in reason_tally if r in REASON_HELPER]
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

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back to the report menu...")
