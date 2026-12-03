import boto3
import botocore.exceptions
import gzip
import json
import os
import re
import shutil
import tempfile
from datetime import datetime, timedelta, timezone


class AWSError(Exception):
    """Raised when a boto3 API call fails."""
    pass


def _handle_aws_error(e, context):
    """Convert botocore exceptions to a user-friendly AWSError."""
    if isinstance(e, botocore.exceptions.NoCredentialsError):
        raise AWSError(f"No AWS credentials found. Configure credentials via 'aws configure' or environment variables.")
    if isinstance(e, (botocore.exceptions.TokenRetrievalError,
                      botocore.exceptions.UnauthorizedSSOTokenError,
                      botocore.exceptions.SSOTokenLoadError)):
        raise AWSError("AWS SSO session has expired or is invalid. "
                       "Run 'aws sso login' (with your --profile, if you use one) and try again.")
    if isinstance(e, botocore.exceptions.EndpointConnectionError):
        raise AWSError(f"Could not reach AWS during {context}: {e}. "
                       f"Check the region name and your network or proxy settings.")
    if isinstance(e, botocore.exceptions.ClientError):
        code = e.response['Error']['Code']
        msg = e.response['Error']['Message']
        raise AWSError(f"AWS API error during {context}: {code} - {msg}")
    raise AWSError(f"AWS error during {context}: {e}")


def _make_private_dir(path):
    """
    Create a cache session directory and its parent cache root with
    owner-only (0o700) permissions.

    Cached logs contain client IPs, URLs and user agents, so the directories
    are created readable by the current user only rather than inheriting the
    default (often world-readable) permissions of the shared temp directory.
    The mode is ignored on Windows, where %TEMP% is already per-user.
    """
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    os.makedirs(path, mode=0o700, exist_ok=True)


# Suffix of the in-progress download folder. A download writes into
# '<session>.partial' and is renamed to '<session>' only once it completes, so
# an interrupted download (Ctrl+C, network or AWS error) is never reused.
PARTIAL_SUFFIX = '.partial'


def _session_folder_name(label, identifier, timestamp, padding_minutes, source):
    """
    Return the cache session folder name for a download request.

    Format: '<label>_<identifier>_<YYYYMMDDTHHmmZ>_p<padding>_<source>', e.g.
    'alb-access-logs_app.my-alb.abc123_20261019T1100Z_p15_s3'. Padding (whole
    minutes) and source ('s3' or 'cloudwatch') are part of the name so a
    request with a different time window or log source never reuses another
    request's files. Older caches used '<label>_<identifier>_<timestamp>'.
    """
    safe_ts = timestamp.strftime('%Y%m%dT%H%MZ')
    return f"{label}_{identifier}_{safe_ts}_p{int(padding_minutes)}_{source}"


def _start_partial_dir(final_dir):
    """
    Create (owner-only) and return the '.partial' folder to download into.

    A stale '.partial' left by an earlier interrupted run is removed first, so
    a new download never builds on incomplete files. Only that exact folder is
    removed.
    """
    partial_dir = final_dir + PARTIAL_SUFFIX
    if os.path.isdir(partial_dir):
        shutil.rmtree(partial_dir)
    _make_private_dir(partial_dir)
    return partial_dir


def _discard_partial_dir(partial_dir):
    """Remove an incomplete '.partial' folder after a failed or interrupted download."""
    shutil.rmtree(partial_dir, ignore_errors=True)


def _finish_partial_dir(partial_dir, final_dir):
    """
    Atomically publish a completed download by renaming '.partial' to the final name.

    The final folder can only exist here if it is empty (a non-empty one is
    reused before downloading), e.g. from an earlier run that found no logs;
    it is removed so the rename also works on Windows. The rename keeps the
    0o700 mode set by _make_private_dir.
    """
    if os.path.isdir(final_dir):
        os.rmdir(final_dir)
    os.replace(partial_dir, final_dir)
    return final_dir


# Real ELB log object names only use letters, digits, '.', '_' and '-'.
_SAFE_LOG_FILENAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]*$')


def _safe_local_path(output_dir, filename):
    """
    Return the local path to save a downloaded log file to, or None if unsafe.

    The filename comes from an S3 object key, which anyone with write access to
    the log bucket controls. Only plain ELB-style names are accepted, and the
    resolved path must stay inside the session cache folder, so names such as
    '..\\..\\x' or 'C:\\x' (path separators on Windows) cannot write elsewhere.
    """
    if not _SAFE_LOG_FILENAME_RE.match(filename):
        return None
    root = os.path.realpath(output_dir)
    dest = os.path.realpath(os.path.join(root, filename))
    if os.path.commonpath([root, dest]) != root:
        return None
    return dest


def _parse_problem_timestamp(timestamp_str):
    """
    Parse a problem timestamp string into a UTC-aware datetime.

    Normalises a trailing 'Z' to '+00:00' first because datetime.fromisoformat
    rejects the 'Z' UTC designator on Python < 3.11.

    A naive timestamp (no offset) is treated as already being in UTC, matching
    the documented "ISO format UTC" contract. A timezone-aware timestamp (e.g.
    an explicit '+05:00' offset) is *converted* to the equivalent UTC instant
    with astimezone, so the user's offset is honoured rather than silently
    discarded. (Using replace(tzinfo=utc) on an aware value would relabel the
    wall-clock time as UTC without shifting it, producing a window offset by
    the offset amount.)
    """
    if timestamp_str.endswith('Z'):
        timestamp_str = timestamp_str[:-1] + '+00:00'
    dt = datetime.fromisoformat(timestamp_str)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


# Public alias: the CLI (both interactive and non-interactive gates) validates
# timestamps by calling this single source of truth, so the parsing contract
# (trailing 'Z' normalisation, naive=UTC, aware=convert) cannot drift across
# copies. The underscore-prefixed name is retained for existing callers/tests.
parse_problem_timestamp = _parse_problem_timestamp


# --- Discovery functions -----------------------------------------------------

def list_clbs_with_logging(region):
    """List CLBs that have access logging enabled."""
    try:
        client = boto3.client('elb', region_name=region)
        results = []
        account = boto3.client('sts', region_name=region).get_caller_identity()['Account']

        paginator = client.get_paginator('describe_load_balancers')
        for page in paginator.paginate():
            for lb in page['LoadBalancerDescriptions']:
                attrs = client.describe_load_balancer_attributes(
                    LoadBalancerName=lb['LoadBalancerName']
                )
                access_log = attrs['LoadBalancerAttributes']['AccessLog']
                if access_log.get('Enabled'):
                    results.append({
                        'name': lb['LoadBalancerName'],
                        'lb_type': 'clb',
                        'bucket': access_log['S3BucketName'],
                        'prefix': access_log.get('S3BucketPrefix', ''),
                        'region': region,
                        'account': account,
                        # CLB emits access logs every 5 or 60 minutes
                        # (configurable). The interval is the true span each log
                        # file covers, so it is captured here and used to decide
                        # which files overlap the requested window. Defaults to 5
                        # if AWS ever omits it.
                        'emit_interval': access_log.get('EmitInterval', 5),
                    })
        return results
    except (botocore.exceptions.ClientError, botocore.exceptions.BotoCoreError) as e:
        _handle_aws_error(e, "CLB discovery")


def list_albs_with_logging(region, log_type='access'):
    """List ALBs that have access or connection logging enabled."""
    try:
        client = boto3.client('elbv2', region_name=region)
        results = []

        if log_type == 'connection':
            enabled_key = 'connection_logs.s3.enabled'
            bucket_key = 'connection_logs.s3.bucket'
            prefix_key = 'connection_logs.s3.prefix'
        elif log_type == 'health_check':
            enabled_key = 'health_check_logs.s3.enabled'
            bucket_key = 'health_check_logs.s3.bucket'
            prefix_key = 'health_check_logs.s3.prefix'
        else:
            enabled_key = 'access_logs.s3.enabled'
            bucket_key = 'access_logs.s3.bucket'
            prefix_key = 'access_logs.s3.prefix'

        paginator = client.get_paginator('describe_load_balancers')
        for page in paginator.paginate():
            for lb in page['LoadBalancers']:
                if lb['Type'] != 'application':
                    continue
                attrs = client.describe_load_balancer_attributes(LoadBalancerArn=lb['LoadBalancerArn'])
                attr_map = {a['Key']: a['Value'] for a in attrs['Attributes']}
                if attr_map.get(enabled_key) == 'true':
                    results.append({
                        # ALB/NLB are named by their resource path (e.g.
                        # 'app/my-alb/50dc6c495c0c9188') so the name is the same
                        # whether logs go to S3 or CloudWatch Logs.
                        'name': _get_resource_path_from_arn(lb['LoadBalancerArn']),
                        'arn': lb['LoadBalancerArn'],
                        'lb_type': 'alb',
                        'log_type': log_type,
                        'bucket': attr_map[bucket_key],
                        'prefix': attr_map.get(prefix_key, ''),
                    })
        return results
    except (botocore.exceptions.ClientError, botocore.exceptions.BotoCoreError) as e:
        _handle_aws_error(e, "ALB discovery")


def list_nlbs_with_logging(region):
    """List NLBs that have access logging enabled."""
    try:
        client = boto3.client('elbv2', region_name=region)
        results = []

        paginator = client.get_paginator('describe_load_balancers')
        for page in paginator.paginate():
            for lb in page['LoadBalancers']:
                if lb['Type'] != 'network':
                    continue
                attrs = client.describe_load_balancer_attributes(LoadBalancerArn=lb['LoadBalancerArn'])
                attr_map = {a['Key']: a['Value'] for a in attrs['Attributes']}
                if attr_map.get('access_logs.s3.enabled') == 'true':
                    results.append({
                        # Resource path, as for ALB (see list_albs_with_logging).
                        'name': _get_resource_path_from_arn(lb['LoadBalancerArn']),
                        'arn': lb['LoadBalancerArn'],
                        'lb_type': 'nlb',
                        'bucket': attr_map['access_logs.s3.bucket'],
                        'prefix': attr_map.get('access_logs.s3.prefix', ''),
                    })
        return results
    except (botocore.exceptions.ClientError, botocore.exceptions.BotoCoreError) as e:
        _handle_aws_error(e, "NLB discovery")


def list_nlbs_with_cw_logging(region):
    """List NLBs that have CloudWatch Logs delivery enabled.

    Returns a list of dicts with NLB info and log group details.
    Returns an empty list if permissions are insufficient (graceful fallback).
    """
    try:
        client = boto3.client('logs', region_name=region)
        results = []

        # Find all NLB access log delivery sources
        sources = {}
        paginator = client.get_paginator('describe_delivery_sources')
        for page in paginator.paginate():
            for source in page.get('deliverySources', []):
                if source.get('logType') != 'NLB_ACCESS_LOGS':
                    continue
                if source.get('status') == 'INACTIVE':
                    continue
                arns = source.get('resourceArns', [])
                if arns:
                    sources[source['name']] = arns[0]

        if not sources:
            return results

        # Find deliveries to CloudWatch Logs for these sources
        delivery_paginator = client.get_paginator('describe_deliveries')
        for page in delivery_paginator.paginate():
            for delivery in page.get('deliveries', []):
                source_name = delivery.get('deliverySourceName')
                if source_name not in sources:
                    continue
                if delivery.get('deliveryDestinationType') != 'CWL':
                    continue
                # Skip non-default field delimiters
                delimiter = delivery.get('fieldDelimiter', '')
                if delimiter and delimiter != ' ':
                    continue

                nlb_arn = sources[source_name]
                # Extract resource path from ARN (e.g., net/my-nlb/abc123)
                resource_path = nlb_arn.split(':loadbalancer/')[1]
                nlb_name = resource_path

                # Get destination details for output format and log group
                dest_arn = delivery.get('deliveryDestinationArn', '')
                dest_name = dest_arn.rsplit(':', 1)[-1]
                output_format = 'plain'
                log_group_name = ''

                try:
                    dest_resp = client.get_delivery_destination(name=dest_name)
                    dest = dest_resp.get('deliveryDestination', {})
                    output_format = dest.get('outputFormat', 'plain')
                    log_group_arn = dest.get('deliveryDestinationConfiguration', {}).get('destinationResourceArn', '')
                    if log_group_arn:
                        log_group_name = log_group_arn.split(':log-group:')[1].rstrip(':*')
                except botocore.exceptions.ClientError as dest_err:
                    code = dest_err.response['Error']['Code']
                    if code == 'AccessDeniedException':
                        print(f"  Warning: Permission denied for GetDeliveryDestination - skipping delivery for {nlb_name}")
                    else:
                        print(f"  Warning: GetDeliveryDestination failed ({code}) - skipping delivery for {nlb_name}")
                    continue
                except (KeyError, IndexError, ValueError):
                    # Malformed ARN or unexpected response structure - skip this delivery
                    continue

                if not log_group_name:
                    continue

                results.append({
                    'name': nlb_name,
                    'arn': nlb_arn,
                    'lb_type': 'nlb',
                    'log_source': 'cloudwatch',
                    'log_group_name': log_group_name,
                    'output_format': output_format,
                })

        # Deduplicate: prefer plain over json for the same NLB
        seen = {}
        for item in results:
            arn = item['arn']
            if arn not in seen or (seen[arn]['output_format'] != 'plain' and item['output_format'] == 'plain'):
                seen[arn] = item
        return list(seen.values())

    except botocore.exceptions.ClientError as e:
        code = e.response['Error']['Code']
        if code == 'AccessDeniedException':
            return []
        _handle_aws_error(e, "NLB CloudWatch Logs discovery")
    except botocore.exceptions.BotoCoreError as e:
        _handle_aws_error(e, "NLB CloudWatch Logs discovery")


# Map CloudWatch delivery log types to our internal log_type keys
_ALB_CW_LOG_TYPE_MAP = {
    'ALB_ACCESS_LOGS': 'access',
    'ALB_CONNECTION_LOGS': 'connection',
    'ALB_HEALTH_CHECK_LOGS': 'health_check',
}


def list_albs_with_cw_logging(region, target_log_type=None):
    """List ALBs that have CloudWatch Logs delivery enabled.

    Parameters:
        region: AWS region
        target_log_type: optional filter - 'access', 'connection', or 'health_check'.
                         If None, returns all ALB log types found.

    Returns a list of dicts with ALB info and log group details.
    Returns an empty list if permissions are insufficient (graceful fallback).
    """
    try:
        client = boto3.client('logs', region_name=region)
        results = []

        # Find all ALB log delivery sources
        sources = {}  # source_name -> (arn, log_type)
        paginator = client.get_paginator('describe_delivery_sources')
        for page in paginator.paginate():
            for source in page.get('deliverySources', []):
                log_type_key = source.get('logType', '')
                if log_type_key not in _ALB_CW_LOG_TYPE_MAP:
                    continue
                if source.get('status') == 'INACTIVE':
                    continue
                arns = source.get('resourceArns', [])
                if arns:
                    internal_type = _ALB_CW_LOG_TYPE_MAP[log_type_key]
                    if target_log_type and internal_type != target_log_type:
                        continue
                    sources[source['name']] = (arns[0], internal_type)

        if not sources:
            return results

        # Find deliveries to CloudWatch Logs for these sources
        delivery_paginator = client.get_paginator('describe_deliveries')
        for page in delivery_paginator.paginate():
            for delivery in page.get('deliveries', []):
                source_name = delivery.get('deliverySourceName')
                if source_name not in sources:
                    continue
                if delivery.get('deliveryDestinationType') != 'CWL':
                    continue
                # Skip non-default field delimiters
                delimiter = delivery.get('fieldDelimiter', '')
                if delimiter and delimiter != ' ':
                    continue

                alb_arn, log_type = sources[source_name]
                # Extract resource path from ARN (e.g., app/my-alb/abc123)
                resource_path = alb_arn.split(':loadbalancer/')[1]

                # Get destination details for output format and log group
                dest_arn = delivery.get('deliveryDestinationArn', '')
                dest_name = dest_arn.rsplit(':', 1)[-1]
                output_format = 'plain'
                log_group_name = ''

                try:
                    dest_resp = client.get_delivery_destination(name=dest_name)
                    dest = dest_resp.get('deliveryDestination', {})
                    output_format = dest.get('outputFormat', 'plain')
                    log_group_arn = dest.get('deliveryDestinationConfiguration', {}).get('destinationResourceArn', '')
                    if log_group_arn:
                        log_group_name = log_group_arn.split(':log-group:')[1].rstrip(':*')
                except botocore.exceptions.ClientError as dest_err:
                    code = dest_err.response['Error']['Code']
                    if code == 'AccessDeniedException':
                        print(f"  Warning: Permission denied for GetDeliveryDestination - skipping delivery for {resource_path}")
                    else:
                        print(f"  Warning: GetDeliveryDestination failed ({code}) - skipping delivery for {resource_path}")
                    continue
                except (KeyError, IndexError, ValueError):
                    # Malformed ARN or unexpected response structure - skip this delivery
                    continue

                if not log_group_name:
                    continue

                results.append({
                    'name': resource_path,
                    'arn': alb_arn,
                    'lb_type': 'alb',
                    'log_source': 'cloudwatch',
                    'log_group_name': log_group_name,
                    'output_format': output_format,
                    'log_type': log_type,
                })

        # Deduplicate: per ARN per log_type, prefer plain over json
        seen = {}
        for item in results:
            key = (item['arn'], item['log_type'])
            if key not in seen or (seen[key]['output_format'] != 'plain' and item['output_format'] == 'plain'):
                seen[key] = item
        return list(seen.values())

    except botocore.exceptions.ClientError as e:
        code = e.response['Error']['Code']
        if code == 'AccessDeniedException':
            return []
        _handle_aws_error(e, "ALB CloudWatch Logs discovery")
    except botocore.exceptions.BotoCoreError as e:
        _handle_aws_error(e, "ALB CloudWatch Logs discovery")


# --- Helpers -----------------------------------------------------------------

def _get_resource_path_from_arn(arn):
    """Return the ALB/NLB resource path from its ARN, e.g. 'app/my-alb/50dc6c495c0c9188'."""
    return arn.split(':loadbalancer/')[1]


def _get_lb_id_from_arn(arn):
    """Extract load-balancer-id from ARN, replacing / with ."""
    resource = arn.split(':loadbalancer/')[1]
    return resource.replace('/', '.')


def _get_account_from_arn(arn):
    return arn.split(':')[4]


def _get_region_from_arn(arn):
    return arn.split(':')[3]


def _generate_s3_prefixes(prefix, account, region, start_dt, end_dt):
    """Generate S3 prefixes for each day in the time range."""
    base = f"AWSLogs/{account}/elasticloadbalancing/{region}"
    if prefix:
        base = f"{prefix}/{base}"

    prefixes = []
    current = start_dt.date()
    while current <= end_dt.date():
        prefixes.append(f"{base}/{current.year:04d}/{current.month:02d}/{current.day:02d}/")
        current += timedelta(days=1)
    return prefixes


def _end_time_index(parts):
    """Return the index of the YYYYMMDDTHHmmZ end-time part in a split filename, or None."""
    for i, part in enumerate(parts):
        if part.endswith('Z') and 'T' in part and len(part) == 14:
            try:
                datetime.strptime(part, '%Y%m%dT%H%MZ')
            except ValueError:
                continue  # time-shaped but not a real time; keep looking
            return i
    return None


def _file_in_window(filename, identifier, start_dt, end_dt, file_span_minutes=5):
    """Check if a log file belongs to our LB and falls within our time window.

    The filename encodes the interval *end* time; the file covers the
    file_span_minutes leading up to it. ALB/NLB emit every 5 minutes, but CLB
    can emit every 5 or 60 minutes, so the caller passes the LB's real interval.
    Using a too-short span here would wrongly discard a long (e.g. 60-minute)
    file when the incident falls earlier than the last few minutes of its span.

    The load balancer part of every ELB log filename sits immediately before
    the end-time part (for example ..._eu-west-1_my-clb_20240315T1500Z_...), so
    it must equal the identifier exactly. A substring check would let a CLB
    named 'web' also pick up 'web-2' or 'old-web' files.
    """
    parts = filename.split('_')
    idx = _end_time_index(parts)
    if idx is None or idx == 0 or parts[idx - 1] != identifier:
        return False
    end_time = datetime.strptime(parts[idx], '%Y%m%dT%H%MZ').replace(tzinfo=timezone.utc)
    file_start = end_time - timedelta(minutes=file_span_minutes)
    return file_start < end_dt and end_time > start_dt


# --- Download ----------------------------------------------------------------

# When CloudWatch Logs delivery is enabled for an ALB/NLB, AWS creates this
# stream in the destination log group with a single permissions-validation
# message that is not real log data. It must be excluded so report modules do
# not parse it as a log record.
_CW_DELIVERY_VALIDATION_STREAM = 'log_stream_created_by_aws_to_validate_log_delivery_subscriptions'

# Field order for converting JSON format to plain text
_NLB_FIELD_ORDER = [
    'type', 'version', 'time', 'elb', 'listener', 'client_port',
    'destination_port', 'connection_time', 'tls_handshake_time',
    'received_bytes', 'sent_bytes', 'incoming_tls_alert', 'chosen_cert_arn',
    'chosen_cert_serial', 'tls_cipher', 'tls_protocol_version',
    'tls_keyexchange', 'domain_name', 'alpn_fe_protocol', 'alpn_be_protocol',
    'alpn_client_preference_list', 'tls_connection_creation_time',
]

# ALB access log JSON field keys (reference for _format_alb_access_log_record).
# The formatter hardcodes field ordering and quoting because the access log format
# requires combining fields (client:port, target:port, "request") that don't map to
# a simple join. This list documents the JSON keys for maintainability.
_ALB_ACCESS_LOG_FIELD_ORDER = [
    'type', 'time', 'elb', 'client_ip', 'client_port', 'target_ip', 'target_port',
    'request_processing_time', 'target_processing_time', 'response_processing_time',
    'elb_status_code', 'target_status_code', 'received_bytes', 'sent_bytes',
    'request_verb', 'request_url', 'request_proto',
    'user_agent', 'ssl_cipher', 'ssl_protocol', 'target_group_arn', 'trace_id',
    'domain_name', 'chosen_cert_arn', 'matched_rule_priority', 'request_creation_time',
    'actions_executed', 'redirect_url', 'lambda_error_reason',
    'target_port_list', 'target_status_code_list',
    'classification', 'classification_reason', 'conn_trace_id',
    'transformed_host', 'transformed_uri', 'request_transform_status', 'ip_address',
]

# ALB connection log field order for JSON-to-plain conversion.
# S3 format: time client_ip client_port listener_port tls_protocol tls_cipher
#   handshake_latency subject validity serial tls_verify_status conn_trace_id tls_keyexchange
#   elb ip_address
_ALB_CONNECTION_LOG_FIELD_ORDER = [
    'time', 'client_ip', 'client_port', 'listener_port', 'tls_protocol', 'tls_cipher',
    'tls_handshake_time', 'leaf_client_cert_subject', 'leaf_client_cert_validity',
    'leaf_client_cert_serial_number', 'tls_verify_status', 'conn_trace_id', 'tls_keyexchange',
    'elb', 'ip_address',
]

# ALB health check log field order for JSON-to-plain conversion.
# S3 format: type time latency target target_group status status_code reason_code
#   elb ip_address
_ALB_HEALTH_CHECK_LOG_FIELD_ORDER = [
    'type', 'time', 'target_health_check_latency', 'target', 'target_group',
    'target_health_status', 'target_status_code', 'target_health_reason_code',
    'elb', 'ip_address',
]

# Fields that appear quoted in S3 ALB connection log format
_ALB_CONNECTION_LOG_QUOTED_FIELDS = {
    'leaf_client_cert_subject',
}


def _format_alb_access_log_record(record):
    """Convert a JSON record to S3-compatible ALB access log line.

    Reconstructs combined fields (client:port, target:port, "request") and adds
    quotes around fields that are quoted in S3 format.
    """
    def _get(key):
        v = record.get(key)
        return '-' if v is None or v == '' else str(v)

    parts = [
        _get('type'),
        _get('time'),
        _get('elb'),
        f"{_get('client_ip')}:{_get('client_port')}",     # client:port combined
        f"{_get('target_ip')}:{_get('target_port')}",     # target:port combined
        _get('request_processing_time'),
        _get('target_processing_time'),
        _get('response_processing_time'),
        _get('elb_status_code'),
        _get('target_status_code'),
        _get('received_bytes'),
        _get('sent_bytes'),
        f'"{_get("request_verb")} {_get("request_url")} {_get("request_proto")}"',  # request
        f'"{_get("user_agent")}"',
        _get('ssl_cipher'),
        _get('ssl_protocol'),
        _get('target_group_arn'),
        f'"{_get("trace_id")}"',
        f'"{_get("domain_name")}"',
        f'"{_get("chosen_cert_arn")}"',
        _get('matched_rule_priority'),
        _get('request_creation_time'),
        f'"{_get("actions_executed")}"',
        f'"{_get("redirect_url")}"',
        f'"{_get("lambda_error_reason")}"',
        f'"{_get("target_port_list")}"',
        f'"{_get("target_status_code_list")}"',
        f'"{_get("classification")}"',
        f'"{_get("classification_reason")}"',
        _get('conn_trace_id'),
        f'"{_get("transformed_host")}"',
        f'"{_get("transformed_uri")}"',
        f'"{_get("request_transform_status")}"',
        _get('ip_address'),                               # node IP (trailing, bare)
    ]
    return ' '.join(parts)


def _format_alb_connection_log_record(record):
    """Convert a JSON record to S3-compatible ALB connection log line.

    The subject field is quoted in S3 format; all others are plain.
    """
    def _get(key):
        v = record.get(key)
        return '-' if v is None or v == '' else str(v)

    parts = []
    for field in _ALB_CONNECTION_LOG_FIELD_ORDER:
        val = _get(field)
        if field in _ALB_CONNECTION_LOG_QUOTED_FIELDS:
            parts.append(f'"{val}"')
        else:
            parts.append(val)
    return ' '.join(parts)


def _format_simple_record(record, field_order):
    """Convert a JSON record to plain space-delimited line (no quoting)."""
    return ' '.join('-' if (v := record.get(f)) is None or v == '' else str(v) for f in field_order)


def download_logs_from_cloudwatch(lb_info, timestamp_str, padding_minutes=15, region=None,
                                  field_order=None, folder_label=None, format_record=None):
    """
    Download access logs from CloudWatch Logs for the given time window.
    Returns the path to the directory containing log files.
    Raises AWSError if CloudWatch operations fail.

    Parameters:
        lb_info: dict with 'arn', 'log_group_name', 'output_format' keys
        timestamp_str: ISO format UTC timestamp
        padding_minutes: time window padding (default 15)
        region: AWS region override
        field_order: list of JSON field keys for simple join conversion (default: _NLB_FIELD_ORDER)
        folder_label: folder name prefix (default: 'nlb-access-logs')
        format_record: optional callable(record) -> str for custom JSON conversion
    """
    if field_order is None:
        field_order = _NLB_FIELD_ORDER
    if folder_label is None:
        folder_label = 'nlb-access-logs'

    timestamp = _parse_problem_timestamp(timestamp_str)
    start_dt = timestamp - timedelta(minutes=padding_minutes)
    end_dt = timestamp + timedelta(minutes=padding_minutes)

    identifier = _get_lb_id_from_arn(lb_info['arn'])
    safe_ts = timestamp.strftime('%Y%m%dT%H%MZ')
    folder_name = _session_folder_name(folder_label, identifier, timestamp,
                                       padding_minutes, 'cloudwatch')
    output_dir = os.path.join(tempfile.gettempdir(), 'elb-log-analysis-cli', folder_name)

    if os.path.exists(output_dir) and os.listdir(output_dir):
        print(f"\nLogs already downloaded at: {output_dir}")
        return output_dir

    # Download into '<output_dir>.partial' and rename it to output_dir only on
    # success, so an interrupted download is never mistaken for a cached one.
    partial_dir = _start_partial_dir(output_dir)

    log_group_name = lb_info['log_group_name']
    output_format = lb_info.get('output_format', 'plain')
    is_json = output_format == 'json'

    start_ms = int(start_dt.timestamp() * 1000)
    end_ms = int(end_dt.timestamp() * 1000)

    # Lines are written to the .log.gz as each page arrives (not collected in
    # memory first), so memory stays flat however wide the time window is. The
    # file lives in the '.partial' folder, so an interrupted download is
    # discarded below and never reused.
    output_file = os.path.join(partial_dir, f"cloudwatch_logs_{safe_ts}.log.gz")

    try:
        client = boto3.client('logs', region_name=region)
        kwargs = {
            'logGroupName': log_group_name,
            'startTime': start_ms,
            'endTime': end_ms,
            'interleaved': True,
        }

        event_count = 0
        # Always write UTF-8 so the report modules (which read UTF-8) see the same
        # bytes on every OS; Windows would otherwise use its locale code page.
        with gzip.open(output_file, 'wt', encoding='utf-8') as f:
            while True:
                response = client.filter_log_events(**kwargs)
                for event in response.get('events', []):
                    # Skip the AWS-injected delivery-validation stream (not real log data).
                    if event.get('logStreamName') == _CW_DELIVERY_VALIDATION_STREAM:
                        continue
                    message = event['message'].rstrip('\n')
                    if is_json:
                        try:
                            record = json.loads(message)
                            if format_record:
                                message = format_record(record)
                            else:
                                message = ' '.join('-' if (v := record.get(f)) is None or v == '' else str(v) for f in field_order)
                        except (json.JSONDecodeError, TypeError):
                            continue
                    f.write(message + '\n')
                    event_count += 1
                    if event_count % 10000 == 0:
                        print(f"  Downloaded {event_count} log entries...", flush=True)

                next_token = response.get('nextToken')
                if not next_token:
                    break
                kwargs['nextToken'] = next_token

    except botocore.exceptions.ClientError as e:
        _discard_partial_dir(partial_dir)
        code = e.response['Error']['Code']
        if code == 'ResourceNotFoundException':
            raise AWSError(f"Log group not found: {log_group_name} - the CloudWatch log group may have been deleted.")
        _handle_aws_error(e, "log download from CloudWatch")
    except botocore.exceptions.BotoCoreError as e:
        _discard_partial_dir(partial_dir)
        _handle_aws_error(e, "log download from CloudWatch")
    except BaseException:
        # Any other interruption (e.g. Ctrl+C) or a failed write: drop the
        # incomplete download.
        _discard_partial_dir(partial_dir)
        raise

    if event_count == 0:
        # Remove the empty .log.gz so the folder is empty, as before.
        os.remove(output_file)
        print(f"\nNo log entries found in the specified time window.")
        print(f"Time window: {start_dt.isoformat()} to {end_dt.isoformat()}")
        # Publish the empty folder so callers can report "no logs"; an empty
        # folder is never treated as a reusable cache.
        return _finish_partial_dir(partial_dir, output_dir)

    _finish_partial_dir(partial_dir, output_dir)

    print(f"\nDownloaded {event_count} log entries to: {output_dir}")
    print(f"Time window: {start_dt.isoformat()} to {end_dt.isoformat()}")
    return output_dir


def download_logs(lb_info, timestamp_str, padding_minutes=15):
    """
    Download logs for any LB type for the given time window.
    Returns the path to the directory containing log files.
    Raises AWSError if S3 operations fail.
    """
    timestamp = _parse_problem_timestamp(timestamp_str)
    start_dt = timestamp - timedelta(minutes=padding_minutes)
    end_dt = timestamp + timedelta(minutes=padding_minutes)

    lb_type = lb_info['lb_type']
    bucket = lb_info['bucket']
    prefix = lb_info['prefix']

    # Each log file covers this many minutes up to the end-time in its name.
    # ALB/NLB always emit every 5 minutes; CLB can emit every 5 or 60 minutes,
    # so a CLB's real interval (captured at discovery) is used to decide which
    # files overlap the window. Without this, a 60-minute CLB file is treated as
    # a 5-minute file and wrongly skipped for incidents earlier in the hour.
    file_span_minutes = lb_info.get('emit_interval', 5) if lb_type == 'clb' else 5

    if lb_type == 'clb':
        account = lb_info['account']
        region = lb_info['region']
        identifier = lb_info['name']
        log_type_label = 'clb-access-logs'
    else:
        arn = lb_info['arn']
        account = _get_account_from_arn(arn)
        region = _get_region_from_arn(arn)
        identifier = _get_lb_id_from_arn(arn)
        if lb_type == 'nlb':
            log_type_label = 'nlb-access-logs'
        elif lb_info.get('log_type') == 'connection':
            log_type_label = 'alb-connection-logs'
        elif lb_info.get('log_type') == 'health_check':
            log_type_label = 'alb-health-check-logs'
        else:
            log_type_label = 'alb-access-logs'

    folder_name = _session_folder_name(log_type_label, identifier, timestamp,
                                       padding_minutes, 's3')
    output_dir = os.path.join(tempfile.gettempdir(), 'elb-log-analysis-cli', folder_name)

    if os.path.exists(output_dir) and os.listdir(output_dir):
        print(f"\nLogs already downloaded at: {output_dir}")
        return output_dir

    # Download into '<output_dir>.partial' and rename it to output_dir only on
    # success, so an interrupted download is never mistaken for a cached one.
    partial_dir = _start_partial_dir(output_dir)

    try:
        s3 = boto3.client('s3', region_name=region)
        s3_prefixes = _generate_s3_prefixes(prefix, account, region, start_dt, end_dt)

        is_conn_log = lb_info.get('log_type') == 'connection'
        is_health_check_log = lb_info.get('log_type') == 'health_check'

        downloaded = 0
        skipped_unsafe = 0
        for s3_prefix in s3_prefixes:
            paginator = s3.get_paginator('list_objects_v2')
            for page in paginator.paginate(Bucket=bucket, Prefix=s3_prefix):
                for obj in page.get('Contents', []):
                    key = obj['Key']
                    filename = key.split('/')[-1]

                    # Filter by log type prefix
                    if is_conn_log and not filename.startswith('conn_log_'):
                        continue
                    if is_health_check_log and not filename.startswith('health_check_log_'):
                        continue
                    if not is_conn_log and not is_health_check_log:
                        if filename.startswith('conn_log_') or filename.startswith('health_check_log_'):
                            continue

                    if _file_in_window(filename, identifier, start_dt, end_dt, file_span_minutes):
                        dest = _safe_local_path(partial_dir, filename)
                        if dest is None:
                            skipped_unsafe += 1
                            continue
                        s3.download_file(bucket, key, dest)
                        downloaded += 1
    except (botocore.exceptions.ClientError, botocore.exceptions.BotoCoreError) as e:
        _discard_partial_dir(partial_dir)
        _handle_aws_error(e, "log download from S3")
    except (boto3.exceptions.Boto3Error, OSError) as e:
        # download_file can also fail outside botocore: S3 transfer errors
        # (S3TransferFailedError, RetriesExceededError) or a local write error
        # such as a full disk. Report these as a one-line error, not a traceback.
        _discard_partial_dir(partial_dir)
        raise AWSError(f"Log download from S3 failed: {e}")
    except BaseException:
        # Any other interruption (e.g. Ctrl+C): drop the incomplete download.
        _discard_partial_dir(partial_dir)
        raise

    # Publish the completed download (possibly empty, so callers can report
    # "no logs"; an empty folder is never treated as a reusable cache).
    _finish_partial_dir(partial_dir, output_dir)

    if skipped_unsafe:
        print(f"\nSkipped {skipped_unsafe} object(s) in s3://{bucket} with unexpected "
              f"names (not valid ELB log file names).")
    print(f"\nDownloaded {downloaded} log file(s) to: {output_dir}")
    print(f"Time window: {start_dt.isoformat()} to {end_dt.isoformat()}")
    return output_dir
