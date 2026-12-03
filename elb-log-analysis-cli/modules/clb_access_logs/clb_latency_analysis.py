TITLE = "Latency Analysis"

DESCRIPTION = """Shows P99/P80/P50 latency over time for all three processing times, and allows
filtering by a backend_processing_time threshold to identify which requests and
backends are experiencing slow responses."""

import os
import re
import pandas as pd
from tabulate import tabulate

from modules.parser_common import minute_key

REQUEST_RE = re.compile(r'"(\S+) (\S+) \S+"')


def _ms(seconds):
    """Format a latency in seconds as milliseconds, or None for a minute with no data.

    tabulate prints None as '-' (missingval) and keeps the column numerically aligned.
    """
    return None if pd.isna(seconds) else f"{seconds*1000:.2f}"


def run(log_dir, run_context=None):
    """Parse CLB access logs and display latency analysis."""
    rows = []

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log'):
            continue
        with open(os.path.join(log_dir, filename), 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.split(' ')
                if len(fields) < 12:
                    continue
                try:
                    req_time = float(fields[4])
                    backend_time = float(fields[5])
                    resp_time = float(fields[6])
                except ValueError:
                    continue
                if req_time < 0 or backend_time < 0 or resp_time < 0:
                    continue
                client_ip = fields[2].rsplit(':', 1)[0]
                backend_ip = fields[3].rsplit(':', 1)[0]
                match = REQUEST_RE.search(line)
                if match:
                    method = match.group(1)
                    url = match.group(2)
                    if '://' in url:
                        path = '/' + url.split('/', 3)[-1] if url.count('/') > 2 else '/'
                    else:
                        path = url
                    request = f"{method} {path}"
                else:
                    request = '-'
                rows.append((minute_key(fields[0]), fields[0][:19], client_ip, backend_ip, request, req_time, backend_time, resp_time))

    if not rows:
        print("\nNo valid log entries found.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    df = pd.DataFrame(rows, columns=['minute', 'timestamp', 'client_ip', 'backend_ip', 'request', 'request_time', 'backend_time', 'response_time'])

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
            backend=('backend_time', lambda x, p=pct: x.quantile(p)),
            response=('response_time', lambda x, p=pct: x.quantile(p)),
        )
        grouped.index = pd.to_datetime(grouped.index, format='%Y-%m-%dT%H:%M')
        full_range = pd.date_range(start=grouped.index.min(), end=grouped.index.max(), freq='min')
        # Minutes with no requests have no latency: show '-' rather than 0 ms.
        grouped = grouped.reindex(full_range)
        grouped.index = grouped.index.strftime('%Y-%m-%dT%H:%M')

        table = []
        for minute, row in grouped.iterrows():
            table.append([minute, _ms(row['request']), _ms(row['backend']), _ms(row['response'])])

        print(f"\n{'─'*60}")
        print(f"\n  CLB {label} Latency Over Time\n")
        print(tabulate(table, headers=['Minute (UTC)', f'{label} request_processing_time (ms)', f'{label} backend_processing_time (ms)', f'{label} response_processing_time (ms)'], tablefmt='github', showindex=False, missingval='-'))

    # Helper text
    print(f"\n{'─'*60}")
    print()
    print("  ⚠️  Field definitions:")
    print("  • request_processing_time - time from when the CLB received the request to when it sent")
    print("    the request to a registered instance. High values indicate CLB is overloaded or there")
    print("    are network latency issues between the client and the CLB.")
    print("  • backend_processing_time - time from when the CLB sent the request to the backend to")
    print("    when the backend started sending the response. High values indicate the application")
    print("    is slow (check upstream dependencies: databases, APIs, disk I/O).")
    print("  • response_processing_time - time from when the CLB received the response header from")
    print("    the backend to when it started sending the response to the client. High values indicate")
    print("    network issues between the CLB and the client, or the client is slow to accept data.")

    # Non-interactive mode skips the optional latency threshold filter prompt.
    if run_context is not None and not run_context.interactive:
        return

    # Prompt for threshold in a loop
    while True:
        threshold_input = input("\n🔍 To identify slow backends, enter a backend_processing_time threshold in ms (e.g., 500) or press Enter to go back: ").strip()
        if not threshold_input:
            return

        try:
            threshold_ms = float(threshold_input)
        except ValueError:
            print("Invalid threshold.")
            continue

        threshold = threshold_ms / 1000
        slow = df[df['backend_time'] >= threshold]
        if slow.empty:
            print(f"\nNo requests found with backend_processing_time >= {threshold_ms:.0f}ms")
            continue

        # Per request table
        by_request = slow.groupby(['request']).agg(
            count=('backend_time', 'size'),
            p99=('backend_time', lambda x: x.quantile(0.99) * 1000),
            p80=('backend_time', lambda x: x.quantile(0.80) * 1000),
            p50=('backend_time', lambda x: x.quantile(0.50) * 1000),
            max_time=('backend_time', lambda x: x.max() * 1000),
            avg_time=('backend_time', lambda x: x.mean() * 1000),
        ).sort_values('p99', ascending=False).reset_index().head(10)
        by_request['max_time'] = by_request['max_time'].apply(lambda x: f"{x:.1f}")
        by_request['p99'] = by_request['p99'].apply(lambda x: f"{x:.1f}")
        by_request['p80'] = by_request['p80'].apply(lambda x: f"{x:.1f}")
        by_request['p50'] = by_request['p50'].apply(lambda x: f"{x:.1f}")
        by_request['avg_time'] = by_request['avg_time'].apply(lambda x: f"{x:.1f}")
        by_request.columns = ['Request', 'Count', 'P99', 'P80', 'P50', 'MAX', 'AVG']

        print(f"\n{'─'*60}")
        print(f"\n  Slow Requests >= {threshold_ms:.0f}ms - backend_processing_time (ms)")
        print(f"  ({len(slow):,} found)")
        print(f"\n  By Request (top 10 by P99):\n")
        print(tabulate(by_request.values.tolist(), headers=by_request.columns.tolist(), tablefmt='github', showindex=False))

        # Per backend IP table
        by_backend = slow.groupby(['backend_ip']).agg(
            count=('backend_time', 'size'),
            p99=('backend_time', lambda x: x.quantile(0.99) * 1000),
            p80=('backend_time', lambda x: x.quantile(0.80) * 1000),
            p50=('backend_time', lambda x: x.quantile(0.50) * 1000),
            max_time=('backend_time', lambda x: x.max() * 1000),
            avg_time=('backend_time', lambda x: x.mean() * 1000),
        ).sort_values('p99', ascending=False).reset_index().head(20)
        by_backend['max_time'] = by_backend['max_time'].apply(lambda x: f"{x:.1f}")
        by_backend['p99'] = by_backend['p99'].apply(lambda x: f"{x:.1f}")
        by_backend['p80'] = by_backend['p80'].apply(lambda x: f"{x:.1f}")
        by_backend['p50'] = by_backend['p50'].apply(lambda x: f"{x:.1f}")
        by_backend['avg_time'] = by_backend['avg_time'].apply(lambda x: f"{x:.1f}")
        by_backend.columns = ['Backend IP', 'Count', 'P99', 'P80', 'P50', 'MAX', 'AVG']

        print(f"\n  By Backend IP (top 20 by P99):\n")
        print(tabulate(by_backend.values.tolist(), headers=by_backend.columns.tolist(), tablefmt='github', showindex=False))
