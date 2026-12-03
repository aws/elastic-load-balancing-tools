TITLE = "Latency Analysis"

DESCRIPTION = """Shows P99/P80/P50 latency over time for all three processing times, and allows
filtering by threshold to identify which endpoints and targets are experiencing slow
responses."""

import gzip
import os
import pandas as pd
from tabulate import tabulate
from modules.alb_access_logs.parser import parse_line, minute_key


def _ms(seconds):
    """Format a latency in seconds as milliseconds, or None for a minute with no data.

    tabulate prints None as '-' (missingval) and keeps the column numerically aligned.
    """
    return None if pd.isna(seconds) else f"{seconds*1000:.2f}"


def run(log_dir, run_context=None):
    """Parse ALB access logs and display latency analysis."""
    rows = []

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = parse_line(line)
                if fields is None:
                    continue
                try:
                    req_time = float(fields[5])
                    target_time = float(fields[6])
                    resp_time = float(fields[7])
                except ValueError:
                    continue
                if req_time < 0 or target_time < 0 or resp_time < 0:
                    continue
                # Preserve the full target:port. Containerised targets (ECS/EKS) can share
                # one IP across many ephemeral ports, so the IP alone is not a unique target.
                target = fields[4]
                tg_arn = fields[16]
                tg_name = tg_arn.split(':')[-1] if ':' in tg_arn else tg_arn
                # Extract method and path from request_line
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
                ts = fields[21] if fields[21] != '0' else fields[1]
                rows.append((minute_key(ts), target, tg_name, request, req_time, target_time, resp_time))

    if not rows:
        print("\nNo valid log entries found.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    df = pd.DataFrame(rows, columns=['minute', 'target', 'target_group', 'request', 'request_time', 'target_time', 'response_time'])

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")

    # Lines with a malformed timestamp have no minute: they are left out of the
    # over-time tables but still feed the threshold drill-down below.
    time_df = df[df['minute'].notna()]

    # Percentiles over time (P99, P80, P50)
    for pct, label in [(0.99, 'P99'), (0.8, 'P80'), (0.5, 'P50')]:
        if time_df.empty:
            break
        grouped = time_df.groupby('minute').agg(
            request=('request_time', lambda x, p=pct: x.quantile(p)),
            target=('target_time', lambda x, p=pct: x.quantile(p)),
            response=('response_time', lambda x, p=pct: x.quantile(p)),
        )
        grouped.index = pd.to_datetime(grouped.index, format='%Y-%m-%dT%H:%M')
        full_range = pd.date_range(start=grouped.index.min(), end=grouped.index.max(), freq='min')
        # Minutes with no requests have no latency: show '-' rather than 0 ms.
        grouped = grouped.reindex(full_range)
        grouped.index = grouped.index.strftime('%Y-%m-%dT%H:%M')

        table = []
        for minute, row in grouped.iterrows():
            table.append([minute, _ms(row['request']), _ms(row['target']), _ms(row['response'])])

        print(f"\n{'─'*60}")
        print(f"\n  ALB {label} Latency Over Time\n")
        print(tabulate(table, headers=['Minute (UTC)', f'{label} request_processing_time (ms)', f'{label} target_processing_time (ms)', f'{label} response_processing_time (ms)'], tablefmt='github', showindex=False, missingval='-'))

    # Helper text
    print(f"\n{'─'*60}")
    print()
    print("  ⚠️  Field definitions:")
    print("  • request_processing_time - time from when the ALB received the request to when it sent")
    print("    the request to a target. High values indicate ALB is overloaded or WAF evaluation is slow.")
    print("  • target_processing_time - time from when the ALB sent the request to the target to when")
    print("    the target started sending the response. High values indicate the application is slow.")
    print("  • response_processing_time - time from when the ALB received the response header from")
    print("    the target to when it started sending the response to the client. High values indicate")
    print("    network issues between the ALB and the client, or the client is slow to accept data.")

    # Non-interactive mode skips the optional latency threshold filter prompt.
    if run_context is not None and not run_context.interactive:
        return

    # Prompt for threshold in a loop
    while True:
        threshold_input = input("\n🔍 To identify slow requests and targets, enter a target_processing_time threshold in ms (e.g., 500) or press Enter to go back: ").strip()
        if not threshold_input:
            return

        try:
            threshold_ms = float(threshold_input)
        except ValueError:
            print("Invalid threshold.")
            continue

        threshold = threshold_ms / 1000
        slow = df[df['target_time'] >= threshold]
        if slow.empty:
            print(f"\nNo requests found with target_processing_time >= {threshold_ms:.0f}ms")
            continue

        for tg in sorted(slow['target_group'].unique()):
            tg_slow = slow[slow['target_group'] == tg]

            print(f"\n{'─'*60}")
            print(f"\n  Target Group: {tg} ({len(tg_slow):,} requests >= {threshold_ms:.0f}ms)")
            print(f"  target_processing_time (ms)")

            # Per request table
            by_request = tg_slow.groupby(['request']).agg(
                count=('target_time', 'size'),
                p99=('target_time', lambda x: x.quantile(0.99) * 1000),
                p80=('target_time', lambda x: x.quantile(0.80) * 1000),
                p50=('target_time', lambda x: x.quantile(0.50) * 1000),
                max_time=('target_time', lambda x: x.max() * 1000),
                avg_time=('target_time', lambda x: x.mean() * 1000),
            ).sort_values('p99', ascending=False).reset_index().head(10)
            by_request['max_time'] = by_request['max_time'].apply(lambda x: f"{x:.1f}")
            by_request['p99'] = by_request['p99'].apply(lambda x: f"{x:.1f}")
            by_request['p80'] = by_request['p80'].apply(lambda x: f"{x:.1f}")
            by_request['p50'] = by_request['p50'].apply(lambda x: f"{x:.1f}")
            by_request['avg_time'] = by_request['avg_time'].apply(lambda x: f"{x:.1f}")
            by_request.columns = ['Request', 'Count', 'P99', 'P80', 'P50', 'MAX', 'AVG']

            print(f"\n  By Request (top 10 by P99):\n")
            print(tabulate(by_request.values.tolist(), headers=by_request.columns.tolist(), tablefmt='github', showindex=False))

            # Per target:port table
            by_target = tg_slow.groupby(['target']).agg(
                count=('target_time', 'size'),
                p99=('target_time', lambda x: x.quantile(0.99) * 1000),
                p80=('target_time', lambda x: x.quantile(0.80) * 1000),
                p50=('target_time', lambda x: x.quantile(0.50) * 1000),
                max_time=('target_time', lambda x: x.max() * 1000),
                avg_time=('target_time', lambda x: x.mean() * 1000),
            ).sort_values('p99', ascending=False).reset_index().head(20)
            by_target['max_time'] = by_target['max_time'].apply(lambda x: f"{x:.1f}")
            by_target['p99'] = by_target['p99'].apply(lambda x: f"{x:.1f}")
            by_target['p80'] = by_target['p80'].apply(lambda x: f"{x:.1f}")
            by_target['p50'] = by_target['p50'].apply(lambda x: f"{x:.1f}")
            by_target['avg_time'] = by_target['avg_time'].apply(lambda x: f"{x:.1f}")
            by_target.columns = ['Target:Port', 'Count', 'P99', 'P80', 'P50', 'MAX', 'AVG']

            print(f"\n  By Target:Port (top 20 by P99):\n")
            print(tabulate(by_target.values.tolist(), headers=by_target.columns.tolist(), tablefmt='github', showindex=False))

        print(f"\n{'─'*60}")
        print()
        print("  💡 If specific request types are slow:")
        print("  • The application endpoint may be performing expensive operations")
        print("    (database queries, external API calls, large payload processing).")
        print("  • Check application logs for the slow endpoint to identify bottlenecks.")
        print("  • Consider caching, query optimisation, or async processing for")
        print("    heavy endpoints.")
        print()
        print("  💡 If specific targets are slow:")
        print("  • The target instance may be resource-constrained (CPU, memory, disk I/O).")
        print("  • Check CloudWatch metrics for the target (CPUUtilization, NetworkIn/Out,")
        print("    EBSReadOps/EBSWriteOps). Memory metrics require the CloudWatch Agent.")
        print("  • The target may be in a degraded state - consider replacing it or")
        print("    investigating host-level issues.")
        print("  • If one target is consistently slower than others, it may be an")
        print("    undersized instance type.")
        print("  • Check ENA network performance metrics for possible exceeding of")
        print("    bandwidth, packets per second, connection tracking, or link-local")
        print("    service access limits.")
        print("  • EBS volume performance limits may be causing I/O bottlenecks -")
        print("    check for exceeded IOPS or throughput limits on attached volumes.")
        print()
        print("  📄 Documentation:")
        print("  • EC2 network performance monitoring - https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitoring-network-performance-ena.html")
        print("  • Troubleshoot EBS volume performance - https://repost.aws/knowledge-center/ebs-volume-troubleshoot-performance")
