TITLE = "HTTP 504 Analysis"

DESCRIPTION = """Investigates HTTP 504 (Gateway Timeout) errors separated by origin.
Shows ALB-generated 504s (target status -) and target-generated 504s separately,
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

    time_counts = df['minute'].value_counts().sort_index()
    time_idx = pd.to_datetime(time_counts.index, format='%Y-%m-%dT%H:%M')
    time_counts.index = time_idx
    full_range = pd.date_range(start=time_idx.min(), end=time_idx.max(), freq='min')
    time_counts = time_counts.reindex(full_range, fill_value=0)
    time_table = [[ts.strftime('%Y-%m-%dT%H:%M'), count] for ts, count in time_counts.items()]

    print(f"\n  Over time:\n")
    print(tabulate(time_table, headers=['Minute (UTC)', '504 Count'], tablefmt='github', showindex=False))

    group_counts = df[group_col].value_counts().reset_index()
    group_counts.columns = [group_label, '504 Count']
    group_counts['%'] = (group_counts['504 Count'] / total * 100).round(1)

    print(f"\n{'─'*60}")
    print(f"\n  Per {group_label.lower()}:\n")
    print(tabulate(group_counts.values.tolist(), headers=group_counts.columns.tolist(), tablefmt='github', showindex=False))

    req_vc = df['request'].value_counts()
    req_counts = req_vc.head(20).reset_index()
    req_counts.columns = ['Request', '504 Count']

    print(f"\n{'─'*60}")
    print(f"\n  Top 20 Requests (of {len(req_vc):,} distinct, {total:,} errors):\n")
    print(tabulate(req_counts.values.tolist(), headers=req_counts.columns.tolist(), tablefmt='github', showindex=False))

    client_vc = df['client_ip'].value_counts()
    client_counts = client_vc.head(20).reset_index()
    client_counts.columns = ['Client IP', '504 Count']

    print(f"\n{'─'*60}")
    print(f"\n  Top 20 Clients (of {len(client_vc):,} distinct, {total:,} errors):\n")
    print(tabulate(client_counts.values.tolist(), headers=client_counts.columns.tolist(), tablefmt='github', showindex=False))


def run(log_dir, run_context=None):
    """Parse ALB access logs and investigate 504 errors."""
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
                if fields[8] != '504':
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
                # Preserve raw field 1 (time) and field 21 (request_creation_time)
                # so the ALB-generated section can compute request-to-error elapsed
                # time. parse_line guarantees >=22 fields; the len>21 guard keeps this
                # forward-safe if that ever changes.
                time_raw = fields[1]
                rct_raw = fields[21] if len(fields) > 21 else '-'
                rows.append((minute, node, client_ip, request, target_status, target, time_raw, rct_raw))

    if not rows:
        print("\nNo 504 errors found in the logs.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back...")
        return

    df = pd.DataFrame(rows, columns=['minute', 'node', 'client_ip', 'request', 'target_status', 'target', 'time_raw', 'rct_raw'])

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")

    alb_generated = df[df['target_status'] == '-']
    target_generated = df[df['target_status'] == '504']

    if not alb_generated.empty:
        _print_section(alb_generated, "Load balancer generated HTTP 504 errors", 'node', 'ALB Node')

        # Field 4 (target:port) is authoritative for target identity. The AWS-documented
        # target:port_list (field 25) and target_status_code_list (field 26) currently
        # hold a single item that matches field 4, so no list expansion / retry handling
        # is needed here:
        # https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-access-logs.html
        alb_total = len(alb_generated)
        target_counts = alb_generated['target'].value_counts().head(10).reset_index()
        target_counts.columns = ['Target:Port', '504 Count']
        target_counts['%'] = (target_counts['504 Count'] / alb_total * 100).round(1)

        print(f"\n{'─'*60}")
        print(f"\n  Top 10 target:port ({alb_total:,} ALB-generated 504):\n")
        print(tabulate(target_counts.values.tolist(), headers=target_counts.columns.tolist(), tablefmt='github', showindex=False))

        # Request-to-error elapsed time = time (field 1) - request_creation_time
        # (field 21). For an ALB-generated 504 (Gateway Timeout) this is how long the
        # ALB waited before emitting the error. A delta near the configured
        # idle_timeout.timeout_seconds means the idle timeout was reached waiting on
        # the target; a sub-second delta means the target rejected/failed the
        # connection immediately (e.g. TCP RST), which happens near-instantly.
        # Parse as UTC; unparseable/'-' timestamps become NaT and are dropped.
        t = pd.to_datetime(alb_generated['time_raw'], utc=True, errors='coerce')
        r = pd.to_datetime(alb_generated['rct_raw'], utc=True, errors='coerce')
        delta = (t - r).dt.total_seconds().dropna()
        usable_count = int(delta.notna().sum())
        skipped = alb_total - usable_count

        print(f"\n{'─'*60}")
        if usable_count == 0:
            print(f"\n  Request-to-error elapsed time (0 ALB-generated 504 with timestamps):\n")
            print("  No ALB-generated 504 rows had both a time and request_creation_time;")
            print("  nothing to compute.")
        else:
            # Keep millisecond precision: whole-second rounding would hide the
            # sub-second (immediate rejection) vs ~idle-timeout distinction.
            # MAX then MIN (highest-to-lowest stat ordering per project convention).
            print(f"\n  Request-to-error elapsed time:\n")
            print("  Delta is the elapsed time between the ALB receiving the request (request_creation_time field)")
            print("  and generating the 504 (time field). A value near your configured idle timeout")
            print("  points to the connection idle timeout being reached; a sub-second value points to")
            print("  the target rejecting the connection immediately. 10 seconds could indicate a target connection timeout.\n")
            # Bucket each delta to the nearest whole second using round-half-up
            # (floor(x + 0.5)) rather than pandas' round-half-to-even, so the
            # buckets are predictable and symmetric (e.g. 9.5-10.499s -> 10). Both
            # the 10-second row and the "most common" row derive from this bucket so
            # they agree; a 9.999s delta correctly counts as the 10-second bucket.
            bucket = ((delta + 0.5) // 1).astype(int)
            # Sub-second deltas indicate the target rejected the connection immediately.
            sub_second_pct = ((delta < 1).sum() / usable_count * 100)
            # Share whose delta rounds to 10s - a possible target connection timeout signal.
            ten_sec_pct = ((bucket == 10).sum() / usable_count * 100)
            # Data-derived "common" delta: the whole-second bucket that occurs most
            # often across all deltas (idle-timeout clusters show up here without us
            # hardcoding the configured timeout); on a tie pick the higher value
            # (more likely the idle-timeout cluster than the sub-second cluster).
            counts = bucket.value_counts()
            top = int(counts[counts == counts.max()].index.max())
            common_pct = ((bucket == top).sum() / usable_count * 100)
            elapsed_table = [
                ['MAX delta', f"{delta.max():.3f}s"],
                ['MIN delta', f"{delta.min():.3f}s"],
                ['% delta < 1s (immediate rejection)', f"{sub_second_pct:.1f}%"],
                ['% delta ~10s (target connection timeout)', f"{ten_sec_pct:.1f}%"],
                [f'% delta ~{top}s (most common)', f"{common_pct:.1f}%"],
            ]
            print(tabulate(elapsed_table, headers=['Metric', 'Value'], tablefmt='github', showindex=False))
            if skipped > 0:
                print(f"\n  Note: {skipped:,} row(s) skipped for missing/unparseable timestamps.")

        print(f"\n{'─'*60}")
        print()
        print("  ⚠️  Possible causes:")
        print("  • The ALB failed to establish a connection to the target before the connection timeout (10s)")
        print("  • The target did not respond before the idle timeout period elapsed")
        print("  • Network ACL did not allow traffic from targets to ALB on ephemeral ports (1024-65535)")
        print("  • Target returns content-length larger than entity body; ALB timed out waiting")
        print("  • Lambda target: Lambda service did not respond before connection timeout")
        print("  • SSL handshake timeout (10s) when connecting to a target")
        print("  💡 Recommendations:")
        print("  • Refer to the troubleshooting guide and use process of elimination")
        print("  📄 Documentation:")
        print("  • ALB troubleshooting - https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-troubleshooting.html")
        print("  • Troubleshoot ALB HTTP 504 errors - https://repost.aws/knowledge-center/504-error-alb")
        print("  • Connection idle timeout - https://docs.aws.amazon.com/elasticloadbalancing/latest/application/edit-idle-timeout.html")
        print()
        print("  ℹ️  Interpreting request-to-error elapsed time:")
        print("  • A delta near your configured idle_timeout.timeout_seconds means the")
        print("    idle timeout was reached while waiting on the target")
        print("  • A sub-second delta means the target rejected the connection")
        print("    immediately (e.g. TCP RST)")
        print("  • Compare against YOUR configured idle timeout; it is not present in")
        print("    the access logs and cannot be read by this tool")

    if not target_generated.empty:
        _print_section(target_generated, "Backend target generated HTTP 504 errors", 'target', 'Target:Port')
        print(f"\n{'─'*60}")
        print("  The backend target itself returned HTTP 504 (e.g., upstream timeout).")
        print("  💡 Recommendations:")
        print("  • Check the target application's upstream dependencies for timeouts")
        print("  • Review target application logs for timeout errors to upstream services")
        print("  • Refer to your application vendor documentation for error code specific guidance")

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back...")
