#!/usr/bin/env python3
"""ELB Log Analysis CLI Tool"""

import argparse
import os
import re
import sys
import tempfile
from collections import namedtuple
from dataclasses import dataclass
from tabulate import tabulate
from downloader import (
    list_clbs_with_logging,
    list_albs_with_logging,
    list_nlbs_with_logging,
    list_nlbs_with_cw_logging,
    list_albs_with_cw_logging,
    download_logs,
    download_logs_from_cloudwatch,
    parse_problem_timestamp,
    AWSError,
    PARTIAL_SUFFIX,
)
from modules.alb_access_logs import alb_top_talkers
from modules.alb_access_logs import alb_time_range
from modules.alb_access_logs import alb_payload_size
from modules.alb_access_logs import alb_response_codes
from modules.alb_access_logs import alb_request_count_over_time
from modules.alb_access_logs import alb_target_distribution
from modules.alb_access_logs import alb_latency_analysis
from modules.alb_connection_logs import alb_conn_time_range
from modules.alb_connection_logs import alb_conn_top_talkers
from modules.alb_connection_logs import alb_conn_connection_count_over_time
from modules.alb_connection_logs import alb_conn_tls_handshake_latency
from modules.alb_connection_logs import alb_conn_mtls_conn_errors
from modules.alb_health_check_logs import alb_hc_time_range
from modules.alb_health_check_logs import alb_hc_failure_summary
from modules.alb_health_check_logs import alb_hc_failure_rate_over_time
from modules.alb_health_check_logs import alb_hc_latency
from modules.clb_access_logs import clb_time_range
from modules.clb_access_logs import clb_payload_size
from modules.clb_access_logs import clb_response_codes
from modules.clb_access_logs import clb_request_count_over_time
from modules.clb_access_logs import clb_top_talkers
from modules.clb_access_logs import clb_backend_distribution
from modules.clb_access_logs import clb_latency_analysis
from modules.nlb_access_logs import nlb_time_range
from modules.nlb_access_logs import nlb_front_end_imbalance
from modules.nlb_access_logs import nlb_top_talkers
from modules.nlb_access_logs import nlb_tls_version_cipher
from modules.nlb_access_logs import nlb_tls_certificates
from modules.nlb_access_logs import nlb_tls_handshake_latency
from modules.nlb_access_logs import nlb_tls_alerts
from modules.nlb_access_logs import nlb_connection_duration

CACHE_DIR = os.path.join(tempfile.gettempdir(), 'elb-log-analysis-cli')

# Largest allowed time padding (minutes either side of the problem timestamp).
# +/-24 hours covers "sometime yesterday" while preventing runaway downloads.
MAX_PADDING_MINUTES = 1440

# Time padding used when none is given (minutes either side of the timestamp).
DEFAULT_PADDING_MINUTES = 15


@dataclass
class RunContext:
    """Threads the caller's intent (interactive vs scripted) into every report.

    interactive: when True the report may prompt via input() (menu-driven use);
        when False no input() must be reached (scripted / AI-agent use).
    drill_down: optional drill-down target for the modules that support it.
        None combined with interactive=False means "run ALL drill-downs the
        data supports"; a value runs exactly that one drill-down.
    """
    interactive: bool = True
    drill_down: str | None = None

CLB_ACCESS_LOGS = {
    '1': ('Time Range Summary', clb_time_range),
    '2': ('Average Payload Size', clb_payload_size),
    '3': ('Response Code Analysis', clb_response_codes),
    '4': ('Request Count Over Time', clb_request_count_over_time),
    '5': ('Top Client Talkers', clb_top_talkers),
    '6': ('Backend Distribution', clb_backend_distribution),
    '7': ('Latency Analysis', clb_latency_analysis),
}

ALB_ACCESS_LOGS = {
    '1': ('Time Range Summary', alb_time_range),
    '2': ('Average Payload Size', alb_payload_size),
    '3': ('Response Code Analysis', alb_response_codes),
    '4': ('Request Count Over Time', alb_request_count_over_time),
    '5': ('Target Request Distribution', alb_target_distribution),
    '6': ('Top Client Talkers', alb_top_talkers),
    '7': ('Latency Analysis', alb_latency_analysis),
}

ALB_CONNECTION_LOGS = {
    '1': ('Time Range Summary', alb_conn_time_range),
    '2': ('Top Talking Clients', alb_conn_top_talkers),
    '3': ('Connection Count Over Time', alb_conn_connection_count_over_time),
    '4': ('TLS Handshake Latency', alb_conn_tls_handshake_latency),
    '5': ('mTLS and Connection Errors', alb_conn_mtls_conn_errors),
}

NLB_ACCESS_LOGS = {
    '1': ('Time Range Summary', nlb_time_range),
    '2': ('Front-end Imbalance', nlb_front_end_imbalance),
    '3': ('Top Talker Client IPs', nlb_top_talkers),
    '4': ('Connection Duration', nlb_connection_duration),
    '5': ('TLS Version and Cipher Distribution', nlb_tls_version_cipher),
    '6': ('TLS Certificate Usage', nlb_tls_certificates),
    '7': ('TLS Handshake Latency', nlb_tls_handshake_latency),
    '8': ('TLS Alerts', nlb_tls_alerts),
}

ALB_HEALTH_CHECK_LOGS = {
    '1': ('Time Range Summary', alb_hc_time_range),
    '2': ('Failure Summary', alb_hc_failure_summary),
    '3': ('Failure Rate Over Time', alb_hc_failure_rate_over_time),
    '4': ('Latency Analysis', alb_hc_latency),
}

LB_TYPES = [
    ('Classic Load Balancer (CLB) - Access Logs', 'clb_access', CLB_ACCESS_LOGS),
    ('Application Load Balancer (ALB) - Access Logs', 'alb_access', ALB_ACCESS_LOGS),
    ('Application Load Balancer (ALB) - Connection Logs', 'alb_connection', ALB_CONNECTION_LOGS),
    ('Application Load Balancer (ALB) - Health Check Logs', 'alb_health_check', ALB_HEALTH_CHECK_LOGS),
    ('Network Load Balancer (NLB) - Access Logs', 'nlb_access', NLB_ACCESS_LOGS),
]

LOG_TYPE_LABELS = {
    'clb-access-logs': 'CLB Access Logs',
    'alb-access-logs': 'ALB Access Logs',
    'alb-connection-logs': 'ALB Connection Logs',
    'alb-health-check-logs': 'ALB Health Check Logs',
    'nlb-access-logs': 'NLB Access Logs',
}

# Maps folder name prefix to log type key
LOG_TYPE_PREFIXES = {
    'clb-access-logs': 'clb_access',
    'alb-access-logs': 'alb_access',
    'alb-connection-logs': 'alb_connection',
    'alb-health-check-logs': 'alb_health_check',
    'nlb-access-logs': 'nlb_access',
}

REPORTS_BY_TYPE = {
    'clb_access': CLB_ACCESS_LOGS,
    'alb_access': ALB_ACCESS_LOGS,
    'alb_connection': ALB_CONNECTION_LOGS,
    'alb_health_check': ALB_HEALTH_CHECK_LOGS,
    'nlb_access': NLB_ACCESS_LOGS,
}

# Cache folder names are '<log-type-label>_<remainder>'. The remainder is
# '<identifier>_<YYYYMMDDTHHmmZ>_p<padding>_<source>' for current downloads, or
# '<identifier>_<YYYYMMDDTHHmmZ>' for older caches and generated test data.
# Anchoring on the timestamp lets identifiers contain '_' safely.
_SESSION_REMAINDER_RE = re.compile(
    r'^(?P<id>.+)_(?P<ts>\d{8}T\d{4}Z)(?:_p(?P<pad>\d+)_(?P<src>s3|cloudwatch))?$')

SOURCE_LABELS = {'s3': 'S3', 'cloudwatch': 'CloudWatch'}

SessionFolder = namedtuple(
    'SessionFolder', ['label', 'log_type', 'identifier', 'timestamp', 'padding', 'source'])


def _parse_session_folder(folder_name):
    """Parse a cache folder name into a SessionFolder, or None if it does not match.

    padding (int minutes) and source ('s3' / 'cloudwatch') are None for the
    older 3-part '<label>_<identifier>_<timestamp>' format.
    """
    for prefix, log_type in LOG_TYPE_PREFIXES.items():
        if folder_name.startswith(prefix + '_'):
            match = _SESSION_REMAINDER_RE.match(folder_name[len(prefix) + 1:])
            if not match:
                return None
            pad = match.group('pad')
            return SessionFolder(
                label=prefix,
                log_type=log_type,
                identifier=match.group('id'),
                timestamp=match.group('ts'),
                padding=int(pad) if pad is not None else None,
                source=match.group('src'),
            )
    return None


def _format_session_ts(ts):
    """Format a folder timestamp: 20260512T1523Z -> 2026-05-12T15:23Z."""
    return f"{ts[0:4]}-{ts[4:6]}-{ts[6:8]}T{ts[9:11]}:{ts[11:13]}Z"


def prompt_choice(prompt, options):
    """Display numbered options and return the selected item.

    Entering 'q' quits the application cleanly (sys.exit(0)); this gives a
    consistent quit path across every menu backed by this helper (main menu,
    LB type, LB, and log source selection).
    """
    print(f"\n{prompt}")
    for i, opt in enumerate(options, 1):
        print(f"  {i}. {opt}")
    while True:
        choice = input("\nSelect [number or q to quit]: ").strip().lower()
        if choice == 'q':
            sys.exit(0)
        if choice.isdigit() and 1 <= int(choice) <= len(options):
            return int(choice) - 1
        print("Invalid selection, try again.")


def detect_log_type_from_folder(folder_name):
    """Detect log type from the folder naming convention."""
    for prefix, log_type in LOG_TYPE_PREFIXES.items():
        if folder_name.startswith(prefix):
            return log_type
    return None


def discover_previous_sessions():
    """Find cached log directories from previous sessions."""
    if not os.path.isdir(CACHE_DIR):
        return []
    sessions = []
    for folder in sorted(os.listdir(CACHE_DIR)):
        # '.partial' folders are incomplete (interrupted) downloads: never reuse them.
        if folder.endswith(PARTIAL_SUFFIX):
            continue
        folder_path = os.path.join(CACHE_DIR, folder)
        if os.path.isdir(folder_path) and os.listdir(folder_path):
            sessions.append((folder, folder_path))
    return sessions


def discover_lbs(lb_type_key, region):
    """Discover load balancers with logging enabled for the given type."""
    if lb_type_key == 'clb_access':
        return list_clbs_with_logging(region)
    elif lb_type_key in ('alb_access', 'alb_connection', 'alb_health_check'):
        # Map type key to log_type for discovery
        log_type_map = {
            'alb_access': 'access',
            'alb_connection': 'connection',
            'alb_health_check': 'health_check',
        }
        log_type = log_type_map[lb_type_key]

        # Get S3-based ALBs
        s3_lbs = list_albs_with_logging(region, log_type=log_type)
        # Get CloudWatch-based ALBs for this log type
        cw_lbs = list_albs_with_cw_logging(region, target_log_type=log_type)

        # Merge by ARN
        merged = {}
        for lb in s3_lbs:
            lb['log_source'] = 's3'
            merged[lb['arn']] = lb
        for lb in cw_lbs:
            arn = lb['arn']
            if arn in merged:
                merged[arn]['log_source'] = 's3+cloudwatch'
                merged[arn]['cw_info'] = lb
            else:
                merged[arn] = lb

        return list(merged.values())
    elif lb_type_key == 'nlb_access':
        # Merge S3 and CloudWatch NLBs
        s3_lbs = list_nlbs_with_logging(region)
        cw_lbs = list_nlbs_with_cw_logging(region)

        # Index by ARN for merging
        merged = {}
        for lb in s3_lbs:
            lb['log_source'] = 's3'
            merged[lb['arn']] = lb
        for lb in cw_lbs:
            arn = lb['arn']
            if arn in merged:
                merged[arn]['log_source'] = 's3+cloudwatch'
                merged[arn]['cw_info'] = lb
            else:
                merged[arn] = lb

        return list(merged.values())
    else:
        raise ValueError(f"Unknown load balancer type: {lb_type_key}")


def _raised_by_decompression(exc):
    """True if exc was raised inside the gzip/_compression modules (a damaged .gz)."""
    tb = exc.__traceback__
    while tb is not None and tb.tb_next is not None:
        tb = tb.tb_next
    if tb is None:
        return False
    return os.path.basename(tb.tb_frame.f_code.co_filename) in ('gzip.py', '_compression.py')


def _report_failure(title, exc):
    """Print the one-line report failure message (no traceback)."""
    print(f"\n❌ Report \"{title}\" failed: {type(exc).__name__}: {exc}")
    print("   The log files may be damaged or incomplete. Try downloading them "
          "again (delete the cached session first) or report the issue.")


def _run_report(mod, title, log_dir, run_context):
    """
    Run one report module and contain any failure to a short message.

    Report modules parse log files that may be damaged or incomplete (for
    example a truncated .gz from an interrupted download). An unexpected error
    must not show a stack trace or end the interactive session, so it is caught
    here at the CLI boundary. Returns True if the report completed.
    """
    try:
        mod.run(log_dir, run_context)
        return True
    except EOFError as e:
        # EOFError means one of two things. A truncated .gz raises it from inside
        # the gzip module: that is a damaged log, reported below like any other
        # failure. End of input at a report's own prompt (Ctrl+D at a pause, or
        # piped answers running out) raises it from input() in the report itself:
        # that is not a report failure, so let cli() end the program cleanly.
        if not _raised_by_decompression(e):
            raise
        _report_failure(title, e)
        return False
    except Exception as e:  # CLI boundary: never show a traceback to the user
        _report_failure(title, e)
        return False


def run_reports(log_dir, reports):
    """Report selection loop."""
    if not reports:
        print("\nNo reports available for this log type yet.")
        return

    while True:
        table = []
        for key, (name, mod) in reports.items():
            title = mod.TITLE if hasattr(mod, 'TITLE') else name
            summary = mod.DESCRIPTION.strip() if hasattr(mod, 'DESCRIPTION') else ''
            table.append([key, title, summary])
        table.append(['q', 'Quit', ''])

        print(f"\nSelect a report:\n")
        print(tabulate(table, headers=['#', 'Report', 'Description'], tablefmt='grid', showindex=False))

        choice = input("\nSelect report [number or q]: ").strip().lower()
        if choice == 'q':
            break
        if choice in reports:
            name, mod = reports[choice]
            title = getattr(mod, 'TITLE', name)
            if not _run_report(mod, title, log_dir, RunContext(interactive=True)):
                # The module's own pause was not reached; pause so the error is seen.
                input("\nPress Enter to go back to the report menu...")
        else:
            print("Invalid selection.")


def previous_session_flow():
    """Let user pick from previously downloaded log sessions."""
    sessions = discover_previous_sessions()
    if not sessions:
        print("\nNo previous sessions found.")
        return

    # Parse each session into components for table display
    rows = []
    for folder_name, folder_path in sessions:
        session = _parse_session_folder(folder_name)
        if session:
            # Older 3-part folder names carry no padding / source: show '-'.
            padding = f"±{session.padding} min" if session.padding is not None else '-'
            source = SOURCE_LABELS[session.source] if session.source else '-'
            rows.append((LOG_TYPE_LABELS[session.label],
                         session.identifier.replace('.', '/'),
                         _format_session_ts(session.timestamp), padding, source))
            continue
        for prefix, label in LOG_TYPE_LABELS.items():
            if folder_name.startswith(prefix):
                remainder = folder_name[len(prefix) + 1:]
                rows.append((label, remainder, '-', '-', '-'))
                break
        else:
            rows.append((folder_name, '', '', '', ''))

    # Calculate column widths
    headers = ('#', 'Log Type', 'Load Balancer', 'Timestamp', 'Padding', 'Source')
    col_w = [max(len(headers[0]), len(str(len(rows))))]
    col_w += [max(len(headers[i + 1]), max(len(r[i]) for r in rows)) for i in range(5)]

    fmt = "  " + "  ".join(f"{{:<{w}}}" for w in col_w)
    print(f"\n{fmt.format(*headers)}")
    print("  " + "  ".join('─' * w for w in col_w))
    for i, row in enumerate(rows, 1):
        print(fmt.format(i, *row))

    while True:
        choice = input("\nSelect [number or q to quit]: ").strip().lower()
        if choice == 'q':
            sys.exit(0)
        if choice.isdigit() and 1 <= int(choice) <= len(sessions):
            break
        print("Invalid selection, try again.")

    folder_name, log_dir = sessions[int(choice) - 1]
    log_type = detect_log_type_from_folder(folder_name)
    if not log_type:
        print("\nCould not determine log type from folder name.")
        return

    print(f"\nLog directory: {log_dir}")
    run_reports(log_dir, REPORTS_BY_TYPE[log_type])


def _download_cloudwatch_logs(cw_lb, lb_type_key, timestamp, padding, region):
    """Download CloudWatch-delivered logs for the given log type.

    Single source of truth for the per-log-type CloudWatch field-order /
    folder-label / record-formatter wiring, shared by the interactive
    (fetch_logs_flow) and non-interactive (_download_via_source) paths so the
    two cannot drift. cw_lb must already be the CloudWatch LB dict.
    """
    # Import field orders and formatters for CloudWatch log conversion
    from downloader import (
        _NLB_FIELD_ORDER,
        _ALB_CONNECTION_LOG_FIELD_ORDER,
        _ALB_HEALTH_CHECK_LOG_FIELD_ORDER,
        _format_alb_access_log_record,
        _format_alb_connection_log_record,
        _format_simple_record,
    )
    if lb_type_key == 'alb_access':
        return download_logs_from_cloudwatch(
            cw_lb, timestamp, padding, region=region,
            folder_label='alb-access-logs',
            format_record=_format_alb_access_log_record,
        )
    elif lb_type_key == 'alb_connection':
        return download_logs_from_cloudwatch(
            cw_lb, timestamp, padding, region=region,
            field_order=_ALB_CONNECTION_LOG_FIELD_ORDER,
            folder_label='alb-connection-logs',
            format_record=_format_alb_connection_log_record,
        )
    elif lb_type_key == 'alb_health_check':
        return download_logs_from_cloudwatch(
            cw_lb, timestamp, padding, region=region,
            field_order=_ALB_HEALTH_CHECK_LOG_FIELD_ORDER,
            folder_label='alb-health-check-logs',
            format_record=lambda r: _format_simple_record(r, _ALB_HEALTH_CHECK_LOG_FIELD_ORDER),
        )
    else:
        # NLB (default)
        return download_logs_from_cloudwatch(
            cw_lb, timestamp, padding, region=region,
            field_order=_NLB_FIELD_ORDER,
            folder_label='nlb-access-logs',
        )


def fetch_logs_flow():
    """Standard flow: discover LBs, download logs, run reports."""
    while True:
        region = input("Enter AWS region (e.g., us-east-1) [q to quit]: ").strip()
        if region.lower() == 'q':
            sys.exit(0)
        if region:
            break
        print("Region is required.")

    lb_type_idx = prompt_choice("Select load balancer type:", [t[0] for t in LB_TYPES])
    _, lb_type_key, reports = LB_TYPES[lb_type_idx]

    print(f"\nFetching load balancers with logging enabled in {region}...")
    try:
        lbs = discover_lbs(lb_type_key, region)
    except AWSError as e:
        print(f"\nError: {e}")
        sys.exit(1)
    if not lbs:
        print("No load balancers with logging enabled found.")
        sys.exit(1)

    # Display with source indicator for NLBs and ALBs
    if lb_type_key in ('nlb_access', 'alb_access', 'alb_connection', 'alb_health_check'):
        lb_labels = []
        for lb in lbs:
            source = lb.get('log_source', 's3')
            if source == 's3+cloudwatch':
                lb_labels.append(f"{lb['name']} (S3 + CloudWatch)")
            elif source == 'cloudwatch':
                lb_labels.append(f"{lb['name']} (CloudWatch)")
            else:
                lb_labels.append(f"{lb['name']} (S3)")
    else:
        lb_labels = [lb['name'] for lb in lbs]

    lb_idx = prompt_choice("Select load balancer:", lb_labels)
    selected_lb = lbs[lb_idx]

    # For LBs with both sources, prompt which to use
    use_cloudwatch = False
    if selected_lb.get('log_source') == 's3+cloudwatch':
        source_label = "NLB" if lb_type_key == 'nlb_access' else "ALB"
        source_idx = prompt_choice(f"This {source_label} has both S3 and CloudWatch logging. Select log source:", [
            "S3 (legacy access logs)",
            "CloudWatch Logs",
        ])
        if source_idx == 1:
            use_cloudwatch = True
            selected_lb = selected_lb['cw_info']
    elif selected_lb.get('log_source') == 'cloudwatch':
        use_cloudwatch = True

    while True:
        timestamp = input("\nEnter problem timestamp in ISO format UTC (e.g., 2024-03-15T14:30:00) [q to quit]: ").strip()
        if timestamp.lower() == 'q':
            sys.exit(0)
        if not timestamp:
            print("Timestamp is required.")
            continue

        # Validate via the downloader's shared parser so the interactive gate,
        # the non-interactive gate, and the download path all enforce one
        # timestamp contract (trailing 'Z', naive=UTC, aware=convert) and
        # cannot drift. Re-prompt on a malformed value rather than crashing or
        # exiting deep in the download path.
        try:
            parse_problem_timestamp(timestamp)
        except ValueError:
            print(f"Invalid timestamp '{timestamp}'. Expected ISO UTC, "
                  "e.g. 2024-03-15T14:30:00. Please try again.")
            continue

        padding_input = input("Time padding in minutes [default: 15, q to quit]: ").strip()
        # A non-numeric or negative padding must re-prompt, not crash on int().
        if padding_input.lower() == 'q':
            sys.exit(0)
        if padding_input:
            try:
                padding = int(padding_input)
            except ValueError:
                print(f"Invalid padding '{padding_input}'. Enter a whole number "
                      "of minutes. Please try again.")
                continue
            if not 0 <= padding <= MAX_PADDING_MINUTES:
                print(f"Padding must be between 0 and {MAX_PADDING_MINUTES} minutes. "
                      "Please try again.")
                continue
        else:
            padding = DEFAULT_PADDING_MINUTES

        try:
            if use_cloudwatch:
                log_dir = _download_cloudwatch_logs(
                    selected_lb, lb_type_key, timestamp, padding, region)
            else:
                log_dir = download_logs(selected_lb, timestamp, padding)
        except AWSError as e:
            print(f"\nError: {e}")
            sys.exit(1)

        if os.listdir(log_dir):
            break
        print("Try a different timestamp or increase the time padding.")

    run_reports(log_dir, reports)


def delete_cache_flow():
    """Delete all cached log files from the elb-log-analysis-cli temp directory."""
    import shutil
    if not os.path.isdir(CACHE_DIR):
        print("\nNo cache directory found.")
        return
    sessions = discover_previous_sessions()
    # Leftover '.partial' folders (interrupted downloads) are not sessions, but
    # they hold log data and are removed with the rest of the cache.
    partials = [f for f in os.listdir(CACHE_DIR) if f.endswith(PARTIAL_SUFFIX)]
    if not sessions and not partials:
        print("\nNo cached sessions to delete.")
        return
    print(f"\nThis will delete {len(sessions)} cached session(s) from {CACHE_DIR}")
    if partials:
        print(f"It will also delete {len(partials)} incomplete download folder(s).")
    confirm = input("Are you sure? [y/N]: ").strip().lower()
    if confirm == 'y':
        shutil.rmtree(CACHE_DIR)
        print("Cache deleted.")
    else:
        print("Cancelled.")


# ---------------------------------------------------------------------------
# Non-interactive (scripted / AI-agent) entry point
# ---------------------------------------------------------------------------

def _available_sources(lb):
    """Return the log sources available for a discovered LB, in preference order.

    Selection order is deterministic: s3 first, then cloudwatch. CLBs have no
    'log_source' key and are always S3-only.
    """
    src = lb.get('log_source', 's3')
    if src == 's3+cloudwatch':
        return ['s3', 'cloudwatch']
    if src == 'cloudwatch':
        return ['cloudwatch']
    return ['s3']


def _download_via_source(selected_lb, lb_type_key, source, timestamp, padding, region):
    """Download logs for the resolved source, reusing fetch_logs_flow's wiring."""
    if source == 'cloudwatch':
        # For a merged S3+CloudWatch LB the CloudWatch dict lives under 'cw_info';
        # a CloudWatch-only LB is already the CloudWatch dict.
        cw_lb = selected_lb.get('cw_info', selected_lb)
        return _download_cloudwatch_logs(cw_lb, lb_type_key, timestamp, padding, region)
    return download_logs(selected_lb, timestamp, padding)


def _resolve_cached_dir(use_cache, lb_type_key):
    """Resolve --use-cache to a cached session directory.

    'latest' -> most recently modified session folder for the LB type.
    otherwise -> an explicit folder name from discover_previous_sessions().
    Returns the directory path, or None if it cannot be resolved.
    """
    sessions = discover_previous_sessions()
    if use_cache == 'latest':
        matching = [
            (folder, path) for folder, path in sessions
            if detect_log_type_from_folder(folder) == lb_type_key
        ]
        if not matching:
            return None
        return max(matching, key=lambda fp: os.path.getmtime(fp[1]))[1]
    for folder, path in sessions:
        # Match the explicit folder name AND the LB type, mirroring the 'latest'
        # branch: an explicitly-named session of the wrong log type must not be
        # accepted, or report modules would run against mismatched logs.
        if folder == use_cache and detect_log_type_from_folder(folder) == lb_type_key:
            return path
    return None


def _cached_identifier(folder_name):
    """Extract the <identifier> component from a cache folder name.

    Folder names follow '<log-type-label>_<identifier>_<timestamp>' (older
    caches) or '<log-type-label>_<identifier>_<timestamp>_p<padding>_<source>'.
    Returns the identifier component, or None if the name does not match the
    convention.
    """
    session = _parse_session_folder(folder_name)
    return session.identifier if session else None


def _print_report_list(reports):
    """Print the reports registered for a log type (registry-driven)."""
    for key, (name, mod) in reports.items():
        title = mod.TITLE if hasattr(mod, 'TITLE') else name
        summary = mod.DESCRIPTION.strip() if hasattr(mod, 'DESCRIPTION') else ''
        print(f"{key}\t{title}")
        if summary:
            print(f"\t{summary}")


def _print_lb_list(lbs):
    """Print discovered LBs with their available log sources."""
    for lb in lbs:
        sources = '+'.join(_available_sources(lb))
        print(f"{lb['name']}\t{sources}")


def run_noninteractive(args, parser):
    """Drive the tool from CLI arguments (scripted / AI-agent use).

    Validation and exit codes follow the spec: argparse errors (missing required
    args for the chosen path) exit 2; unknown values / not-found / unavailable
    source / no-logs / AWSError exit 1; success exits 0.
    """
    # --lb-type is always required and must be a known registry key.
    if not args.lb_type:
        parser.error("--lb-type is required")
    if args.lb_type not in REPORTS_BY_TYPE:
        print(f"Error: unknown --lb-type '{args.lb_type}'. Valid: {', '.join(REPORTS_BY_TYPE)}")
        sys.exit(1)
    reports = REPORTS_BY_TYPE[args.lb_type]

    # --list-reports: registry-driven, no LB discovery needed.
    if args.list_reports:
        _print_report_list(reports)
        sys.exit(0)

    # --list-lbs: discover and print available sources, then exit.
    if args.list_lbs:
        # Discovery calls the ELB API, which needs a region.
        if not args.region:
            parser.error("--region is required")
        try:
            lbs = discover_lbs(args.lb_type, args.region)
        except AWSError as e:
            print(f"\nError: {e}")
            sys.exit(1)
        if not lbs:
            print("No load balancers with logging enabled found.")
            sys.exit(1)
        _print_lb_list(lbs)
        sys.exit(0)

    # Running reports requires an LB name.
    if not args.lb_name:
        parser.error("--lb-name is required")

    # Resolve report selection (registry-driven, no per-report special-casing).
    if args.report and 'all' in args.report:
        selected_reports = list(reports.items())
    elif args.report:
        selected_reports = []
        for key in args.report:
            if key not in reports:
                print(f"Error: unknown --report '{key}' for --lb-type '{args.lb_type}'. "
                      f"Valid: {', '.join(list(reports) + ['all'])}")
                sys.exit(1)
            selected_reports.append((key, reports[key]))
    else:
        parser.error("--report is required (a registry key, repeatable, or 'all')")

    # Resolve the log directory: cached session or a fresh download.
    if args.use_cache:
        log_dir = _resolve_cached_dir(args.use_cache, args.lb_type)
        if not log_dir:
            print(f"Error: no cached session found for --use-cache '{args.use_cache}' "
                  f"and --lb-type '{args.lb_type}'.")
            sys.exit(1)
        print(f"Using cached logs: {log_dir}")
        # A cached session already fixes the source it was downloaded with, so
        # --source cannot change what is read. Warn (do not fail) when it is
        # supplied together with --use-cache so the caller is not silently
        # misled into thinking the flag took effect, mirroring the non-fatal
        # --lb-name mismatch warning below.
        if args.source:
            print(f"Warning: --source '{args.source}' is ignored with --use-cache; "
                  f"the cached session uses the source it was downloaded with.")
        # The cache is matched by --lb-type only, so warn (do not fail) when the
        # resolved session's identifier does not correspond to --lb-name: the user
        # may intend to reuse the session, but should not be silently misled.
        identifier = _cached_identifier(os.path.basename(log_dir))
        # ALB/NLB names are slash-delimited (e.g. 'app/my-alb/abc123'), but the
        # cache folder identifier stores them with '/' replaced by '.'. Normalise
        # the name the same way and compare exactly (a substring check would let
        # 'web' match a 'web-2' session); keep the warning showing the original.
        normalized_name = args.lb_name.replace('/', '.') if args.lb_name else args.lb_name
        if identifier and args.lb_name and normalized_name != identifier:
            print(f"Warning: --lb-name '{args.lb_name}' does not match the cached "
                  f"session being used ({os.path.basename(log_dir)}).")
    else:
        # A fresh download discovers the LB and pulls logs from AWS, so a region
        # is required here (the --use-cache path above reads logs locally and
        # never needs one).
        if not args.region:
            parser.error("--region is required")
        if not args.timestamp:
            parser.error("--timestamp is required unless --use-cache is given")
        # Validate the timestamp up-front so a malformed value fails cleanly
        # here rather than raising an uncaught ValueError deep in the download
        # path. Uses the downloader's shared parser (single source of truth for
        # the 'Z'/naive/aware contract) so this gate accepts exactly the forms
        # the download path accepts.
        try:
            parse_problem_timestamp(args.timestamp)
        except ValueError:
            print(f"Error: invalid --timestamp '{args.timestamp}'. "
                  "Expected ISO UTC, e.g. 2024-03-15T14:30:00.")
            sys.exit(1)
        try:
            lbs = discover_lbs(args.lb_type, args.region)
        except AWSError as e:
            print(f"\nError: {e}")
            sys.exit(1)
        selected_lb = next((lb for lb in lbs if lb['name'] == args.lb_name), None)
        if selected_lb is None:
            print(f"Error: load balancer '{args.lb_name}' not found with logging enabled.")
            sys.exit(1)

        # Source resolution: an explicit --source must be available; otherwise
        # pick the first available in deterministic order (s3 then cloudwatch).
        available = _available_sources(selected_lb)
        if args.source:
            if args.source not in available:
                print(f"Error: source '{args.source}' not available for '{args.lb_name}'. "
                      f"Available: {', '.join(available)}")
                sys.exit(1)
            source = args.source
        else:
            source = available[0]
        # Print the resolved source so scripted callers can see the choice.
        print(f"Using log source: {source}")

        try:
            log_dir = _download_via_source(
                selected_lb, args.lb_type, source, args.timestamp,
                DEFAULT_PADDING_MINUTES if args.padding is None else args.padding, args.region)
        except AWSError as e:
            print(f"\nError: {e}")
            sys.exit(1)

        if not os.listdir(log_dir):
            print("No logs found in the requested window. Try a wider --padding "
                  "or a different --timestamp.")
            sys.exit(1)

    # Run each selected report non-interactively (no input() is reached).
    # A failing report is reported in one line and the rest still run.
    ctx = RunContext(interactive=False, drill_down=args.drill_down)
    failed = 0
    for key, (name, mod) in selected_reports:
        if not _run_report(mod, getattr(mod, 'TITLE', name), log_dir, ctx):
            failed += 1

    if failed:
        print(f"\n{failed} of {len(selected_reports)} report(s) failed.")
        sys.exit(1)
    sys.exit(0)


def _padding_minutes(value):
    """argparse type: a whole number of minutes between 0 and MAX_PADDING_MINUTES."""
    try:
        minutes = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{value}' is not a whole number of minutes")
    if not 0 <= minutes <= MAX_PADDING_MINUTES:
        raise argparse.ArgumentTypeError(
            f"must be between 0 and {MAX_PADDING_MINUTES} minutes (got {minutes})")
    return minutes


def _build_parser():
    """Build the argparse parser for non-interactive mode."""
    parser = argparse.ArgumentParser(
        prog='elb_log_analysis.py',
        description='Analyse ELB access/connection/health-check logs. '
                    'Run with no arguments for the interactive menu.',
    )
    parser.add_argument('--region', help='AWS region (e.g., us-east-1)')
    parser.add_argument('--list-lbs', action='store_true',
                        help='List load balancers with logging enabled, and their sources, then exit')
    parser.add_argument('--list-reports', action='store_true',
                        help='List reports available for --lb-type, then exit')
    parser.add_argument('--lb-name', help='Target load balancer name')
    parser.add_argument('--lb-type',
                        help='Log type; one of: ' + ', '.join(REPORTS_BY_TYPE))
    parser.add_argument('--source', choices=['s3', 'cloudwatch'],
                        help='Log source; auto-selected (s3 first) when omitted')
    parser.add_argument('--timestamp', help='Problem timestamp, ISO UTC (e.g., 2024-03-15T14:30:00)')
    # default=None (not 15) so an explicit --padding is detectable and, like any
    # other flag, switches to non-interactive mode; None means the default below.
    parser.add_argument('--padding', type=_padding_minutes, default=None,
                        help=f'Time window padding in minutes, 0-{MAX_PADDING_MINUTES} '
                             f'(default: {DEFAULT_PADDING_MINUTES})')
    parser.add_argument('--report', action='append',
                        help="Report registry key, or 'all'. Repeatable to run a subset.")
    parser.add_argument('--drill-down',
                        help='Drill-down target for reports that support it (default: all drill-downs)')
    parser.add_argument('--use-cache',
                        help="Reuse a cached session: 'latest' or an explicit session folder name")
    return parser


def _has_actionable_args(args):
    """True if any non-interactive flag was supplied."""
    return any([
        args.region, args.list_lbs, args.list_reports, args.lb_name,
        args.lb_type, args.source, args.timestamp, args.report,
        args.drill_down, args.use_cache,
        args.padding is not None,
    ])


def cli(argv=None):
    """Top-level entry point: dispatch to interactive menu or non-interactive mode.

    Ctrl+C (KeyboardInterrupt) and end of input (EOFError, e.g. Ctrl+D at a
    prompt or piped input running out) end the program with a one-line message
    instead of a traceback. Downloads in progress already discard their
    '.partial' folder before the interrupt reaches this point.
    """
    try:
        parser = _build_parser()
        args = parser.parse_args(argv)
        if not _has_actionable_args(args):
            main()
            return
        run_noninteractive(args, parser)
    except KeyboardInterrupt:
        print("\nCancelled.")
        sys.exit(130)  # conventional exit code for Ctrl+C (128 + SIGINT)
    except EOFError:
        print("\nInput ended; exiting.")
        sys.exit(1)


def main():
    idx = prompt_choice("What would you like to do?", [
        "Process logs from a previous session",
        "Fetch new logs",
        "Delete cached log files",
    ])

    if idx == 0:
        previous_session_flow()
    elif idx == 1:
        fetch_logs_flow()
    else:
        delete_cache_flow()


if __name__ == '__main__':
    cli()
