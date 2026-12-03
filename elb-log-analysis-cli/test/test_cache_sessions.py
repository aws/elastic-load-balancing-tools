"""Tests for cache session folder naming (padding + source) and atomic downloads.

Covers:
- the folder name includes the padding and the log source, so a different
  window or source never reuses another request's files;
- downloads go into '<session>.partial' and are only renamed to the final
  name on success, so an interrupted download is never reused or listed;
- the shared folder-name parser accepts both the new and the old 3-part names.
"""

import gzip
import os
import stat
import sys
from unittest.mock import MagicMock, patch

import botocore.exceptions
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import downloader  # noqa: E402
import elb_log_analysis as elb  # noqa: E402


ALB_ARN = 'arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/my-alb/abc123'
ALB_ID = 'app.my-alb.abc123'
NLB_ARN = 'arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/net/my-nlb/def456'
NLB_ID = 'net.my-nlb.def456'
PREFIX = 'AWSLogs/123456789012/elasticloadbalancing/eu-west-1/2026/10/19/'
TIMESTAMP = '2026-10-19T11:00:00'
# Suffix of an in-progress download folder (kept literal so the expected
# on-disk contract is pinned independently of the implementation constant).
PARTIAL = '.partial'

GOOD_FILES = [
    f'123456789012_elasticloadbalancing_eu-west-1_{ALB_ID}_20261019T1100Z_10.0.0.1_aaa.log.gz',
    f'123456789012_elasticloadbalancing_eu-west-1_{ALB_ID}_20261019T1105Z_10.0.0.1_bbb.log.gz',
]

ALB_LB_INFO = {'lb_type': 'alb', 'arn': ALB_ARN, 'bucket': 'my-log-bucket',
               'prefix': '', 'log_type': 'access'}
NLB_CW_LB_INFO = {'arn': NLB_ARN, 'log_group_name': '/aws/nlb/my-nlb',
                  'output_format': 'plain'}


@pytest.fixture
def cache_root(tmp_path, monkeypatch):
    """Point both the downloader and the CLI at a cache root under tmp_path."""
    monkeypatch.setattr(downloader.tempfile, 'gettempdir', lambda: str(tmp_path))
    root = tmp_path / 'elb-log-analysis-cli'
    monkeypatch.setattr(elb, 'CACHE_DIR', str(root))
    return root


def _write_dest(bucket, key, dest):
    """download_file stand-in that writes a small file at dest."""
    with open(dest, 'w', encoding='utf-8') as f:
        f.write('x\n')


def _s3_client(download_side_effect=_write_dest, files=GOOD_FILES):
    s3 = MagicMock()
    s3.get_paginator.return_value.paginate.return_value = [
        {'Contents': [{'Key': PREFIX + name} for name in files]},
    ]
    s3.download_file.side_effect = download_side_effect
    return s3


def _download_s3(s3, padding=15):
    with patch.object(downloader.boto3, 'client', return_value=s3):
        return downloader.download_logs(ALB_LB_INFO, TIMESTAMP, padding_minutes=padding)


def _cw_page(n, next_token=None):
    page = {'events': [{'message': f'tls 2.0 line{n}', 'logStreamName': 'stream-1'}]}
    if next_token:
        page['nextToken'] = next_token
    return page


def _download_cw(logs, padding=15):
    with patch.object(downloader.boto3, 'client', return_value=logs):
        return downloader.download_logs_from_cloudwatch(
            NLB_CW_LB_INFO, TIMESTAMP, padding_minutes=padding, region='eu-west-1')


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


# ---------------------------------------------------------------------------
# Folder naming
# ---------------------------------------------------------------------------

def test_s3_folder_name_includes_padding_and_source(cache_root):
    out_dir = _download_s3(_s3_client(), padding=15)
    assert os.path.basename(out_dir) == f'alb-access-logs_{ALB_ID}_20261019T1100Z_p15_s3'
    assert os.path.dirname(out_dir) == str(cache_root)


def test_cloudwatch_folder_name_includes_padding_and_source(cache_root):
    logs = MagicMock()
    logs.filter_log_events.return_value = _cw_page(1)
    out_dir = _download_cw(logs, padding=60)
    assert os.path.basename(out_dir) == f'nlb-access-logs_{NLB_ID}_20261019T1100Z_p60_cloudwatch'


def test_different_padding_uses_different_folder(cache_root):
    s3 = _s3_client()
    dir_15 = _download_s3(s3, padding=15)
    dir_60 = _download_s3(s3, padding=60)
    assert dir_15 != dir_60
    # The second request is a fresh download, not a reuse of the 15-minute window.
    assert s3.download_file.call_count == 2 * len(GOOD_FILES)


def test_s3_and_cloudwatch_use_different_folders(cache_root):
    s3_dir = _download_s3(_s3_client())
    logs = MagicMock()
    logs.filter_log_events.return_value = _cw_page(1)
    with patch.object(downloader.boto3, 'client', return_value=logs):
        cw_dir = downloader.download_logs_from_cloudwatch(
            {'arn': ALB_ARN, 'log_group_name': 'g', 'output_format': 'plain'},
            TIMESTAMP, padding_minutes=15, region='eu-west-1',
            folder_label='alb-access-logs')
    assert s3_dir != cw_dir
    assert cw_dir.endswith('_p15_cloudwatch')
    logs.filter_log_events.assert_called_once()


def test_same_request_twice_downloads_once(cache_root, capsys):
    s3 = _s3_client()
    first = _download_s3(s3)
    second = _download_s3(s3)
    assert first == second
    assert s3.download_file.call_count == len(GOOD_FILES)
    assert 'Logs already downloaded at:' in capsys.readouterr().out


def test_partial_suffix_constant():
    assert downloader.PARTIAL_SUFFIX == PARTIAL


def test_session_folder_name_helper():
    from datetime import datetime, timezone
    ts = datetime(2026, 10, 19, 11, 0, tzinfo=timezone.utc)
    assert (downloader._session_folder_name('clb-access-logs', 'my-clb', ts, 15, 's3')
            == 'clb-access-logs_my-clb_20261019T1100Z_p15_s3')


# ---------------------------------------------------------------------------
# Interrupted downloads (S3)
# ---------------------------------------------------------------------------

def _interrupt_after_first(exc):
    calls = []

    def side_effect(bucket, key, dest):
        calls.append(dest)
        if len(calls) > 1:
            raise exc
        _write_dest(bucket, key, dest)
    return side_effect


def _final_s3_dir(cache_root, padding=15):
    return cache_root / f'alb-access-logs_{ALB_ID}_20261019T1100Z_p{padding}_s3'


@pytest.mark.parametrize('exc, expected', [
    (KeyboardInterrupt(), KeyboardInterrupt),
    (botocore.exceptions.ClientError(
        {'Error': {'Code': 'AccessDenied', 'Message': 'denied'}}, 'GetObject'),
     downloader.AWSError),
    (botocore.exceptions.EndpointConnectionError(endpoint_url='https://s3'),
     downloader.AWSError),
])
def test_interrupted_s3_download_is_not_reused(cache_root, exc, expected):
    with pytest.raises(expected):
        _download_s3(_s3_client(_interrupt_after_first(exc)))

    final_dir = _final_s3_dir(cache_root)
    assert not final_dir.exists()
    assert elb.discover_previous_sessions() == []
    assert elb._resolve_cached_dir('latest', 'alb_access') is None

    # The next call downloads everything again into a fresh final folder.
    s3 = _s3_client()
    out_dir = _download_s3(s3)
    assert out_dir == str(final_dir)
    assert s3.download_file.call_count == len(GOOD_FILES)
    assert sorted(os.listdir(out_dir)) == sorted(GOOD_FILES)
    assert not os.path.exists(out_dir + PARTIAL)


def test_stale_partial_is_removed_and_never_listed(cache_root):
    final_dir = _final_s3_dir(cache_root)
    partial = cache_root / (final_dir.name + PARTIAL)
    partial.mkdir(parents=True)
    (partial / 'leftover.log.gz').write_text('stale')

    # A stale .partial is ignored by discovery and --use-cache.
    assert elb.discover_previous_sessions() == []
    assert elb._resolve_cached_dir('latest', 'alb_access') is None
    assert elb._resolve_cached_dir(partial.name, 'alb_access') is None

    out_dir = _download_s3(_s3_client())
    assert 'leftover.log.gz' not in os.listdir(out_dir)
    assert not partial.exists()


def test_empty_result_is_not_reused(cache_root):
    s3 = _s3_client(files=[])
    out_dir = _download_s3(s3)
    assert os.path.isdir(out_dir)
    assert os.listdir(out_dir) == []
    assert elb.discover_previous_sessions() == []

    # An empty completed folder is not a cache: the next call lists S3 again.
    s3_again = _s3_client()
    assert _download_s3(s3_again) == out_dir
    assert s3_again.download_file.call_count == len(GOOD_FILES)


# ---------------------------------------------------------------------------
# Interrupted downloads (CloudWatch)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('exc, expected', [
    (KeyboardInterrupt(), KeyboardInterrupt),
    (botocore.exceptions.ClientError(
        {'Error': {'Code': 'ThrottlingException', 'Message': 'slow down'}}, 'FilterLogEvents'),
     downloader.AWSError),
])
def test_interrupted_cloudwatch_download_is_not_reused(cache_root, exc, expected):
    logs = MagicMock()
    logs.filter_log_events.side_effect = [_cw_page(1, next_token='t1'), exc]
    with pytest.raises(expected):
        _download_cw(logs)

    final_dir = cache_root / f'nlb-access-logs_{NLB_ID}_20261019T1100Z_p15_cloudwatch'
    assert not final_dir.exists()
    assert elb.discover_previous_sessions() == []
    assert elb._resolve_cached_dir('latest', 'nlb_access') is None

    logs_again = MagicMock()
    logs_again.filter_log_events.side_effect = [_cw_page(1, next_token='t1'), _cw_page(2)]
    out_dir = _download_cw(logs_again)
    assert out_dir == str(final_dir)
    assert logs_again.filter_log_events.call_count == 2
    files = os.listdir(out_dir)
    assert files == ['cloudwatch_logs_20261019T1100Z.log.gz']
    with gzip.open(os.path.join(out_dir, files[0]), 'rt', encoding='utf-8') as f:
        assert f.read().splitlines() == ['tls 2.0 line1', 'tls 2.0 line2']
    assert not os.path.exists(out_dir + PARTIAL)


def test_cloudwatch_write_failure_leaves_no_folder(cache_root):
    logs = MagicMock()
    logs.filter_log_events.return_value = _cw_page(1)
    with patch.object(downloader.gzip, 'open', side_effect=OSError('disk full')):
        with pytest.raises(OSError):
            _download_cw(logs)
    final_dir = cache_root / f'nlb-access-logs_{NLB_ID}_20261019T1100Z_p15_cloudwatch'
    assert not final_dir.exists()
    assert not (cache_root / (final_dir.name + PARTIAL)).exists()


def test_cloudwatch_stale_partial_is_removed(cache_root):
    final_name = f'nlb-access-logs_{NLB_ID}_20261019T1100Z_p15_cloudwatch'
    partial = cache_root / (final_name + PARTIAL)
    partial.mkdir(parents=True)
    (partial / 'leftover.log.gz').write_text('stale')
    logs = MagicMock()
    logs.filter_log_events.return_value = _cw_page(1)
    out_dir = _download_cw(logs)
    assert os.listdir(out_dir) == ['cloudwatch_logs_20261019T1100Z.log.gz']
    assert not partial.exists()


def test_delete_cache_removes_partial_only_cache(cache_root, monkeypatch, capsys):
    partial = cache_root / (f'alb-access-logs_{ALB_ID}_20261019T1100Z_p15_s3' + PARTIAL)
    partial.mkdir(parents=True)
    (partial / 'f.log.gz').write_text('x')
    monkeypatch.setattr('builtins.input', lambda *a: 'y')
    elb.delete_cache_flow()
    assert not cache_root.exists()
    assert 'incomplete download folder' in capsys.readouterr().out


def test_previous_session_table_shows_padding_and_source(cache_root, monkeypatch, capsys):
    _make_session(cache_root, f'alb-access-logs_{ALB_ID}_20261019T1100Z')
    _make_session(cache_root, f'nlb-access-logs_{NLB_ID}_20261019T1100Z_p60_cloudwatch')
    _make_session(cache_root, f'clb-access-logs_my-clb_20261019T1100Z_p15_s3' + PARTIAL)
    monkeypatch.setattr('builtins.input', lambda *a: 'q')
    with pytest.raises(SystemExit):
        elb.previous_session_flow()
    out = capsys.readouterr().out
    assert 'Padding' in out and 'Source' in out
    assert '±60 min' in out and 'CloudWatch' in out
    assert 'my-clb' not in out  # the .partial session is not listed


# ---------------------------------------------------------------------------
# Folder-name parser and labels
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('folder, log_type, identifier, padding, source', [
    (f'alb-access-logs_{ALB_ID}_20261019T1100Z_p15_s3', 'alb_access', ALB_ID, 15, 's3'),
    (f'nlb-access-logs_{NLB_ID}_20261019T1100Z_p60_cloudwatch', 'nlb_access', NLB_ID, 60, 'cloudwatch'),
    ('clb-access-logs_my-clb_20261019T1100Z_p0_s3', 'clb_access', 'my-clb', 0, 's3'),
    # Old 3-part names: every log type label.
    ('clb-access-logs_my-clb_20261019T1100Z', 'clb_access', 'my-clb', None, None),
    (f'alb-access-logs_{ALB_ID}_20261019T1100Z', 'alb_access', ALB_ID, None, None),
    (f'alb-connection-logs_{ALB_ID}_20261019T1100Z', 'alb_connection', ALB_ID, None, None),
    (f'alb-health-check-logs_{ALB_ID}_20261019T1100Z', 'alb_health_check', ALB_ID, None, None),
    (f'nlb-access-logs_{NLB_ID}_20261019T1100Z', 'nlb_access', NLB_ID, None, None),
])
def test_parse_session_folder(folder, log_type, identifier, padding, source):
    session = elb._parse_session_folder(folder)
    assert session is not None
    assert session.log_type == log_type
    assert session.identifier == identifier
    assert session.timestamp == '20261019T1100Z'
    assert session.padding == padding
    assert session.source == source
    assert elb._cached_identifier(folder) == identifier


@pytest.mark.parametrize('folder', [
    'random-folder',
    'alb-access-logs_no-timestamp',
    f'alb-access-logs_{ALB_ID}_20261019T1100Z_p15_ftp',
    f'alb-access-logs_{ALB_ID}_20261019T1100Z' + PARTIAL,
])
def test_parse_session_folder_non_matching(folder):
    assert elb._parse_session_folder(folder) is None
    assert elb._cached_identifier(folder) is None


# ---------------------------------------------------------------------------
# --use-cache with old and new folder names
# ---------------------------------------------------------------------------

def _run_cli(argv):
    """Run cli(argv) and return the SystemExit code (or None if it returned)."""
    try:
        elb.cli(argv)
    except SystemExit as e:
        return e.code if e.code is not None else 0
    return None


def _stub_cli(monkeypatch):
    ran = []
    monkeypatch.setattr(elb, '_run_report',
                        lambda mod, title, log_dir, ctx: ran.append(log_dir) or True)
    monkeypatch.setattr(elb, 'download_logs',
                        lambda *a, **k: pytest.fail('download must not be called with --use-cache'))
    monkeypatch.setattr(elb, 'discover_lbs',
                        lambda *a, **k: pytest.fail('discover must not be called with --use-cache'))
    return ran


def _make_session(cache_root, folder):
    session = cache_root / folder
    session.mkdir(parents=True)
    (session / 'f.log.gz').write_bytes(b'')
    return session


@pytest.mark.parametrize('folder', [
    f'alb-access-logs_{ALB_ID}_20261019T1100Z',
    f'alb-access-logs_{ALB_ID}_20261019T1100Z_p15_s3',
    f'alb-access-logs_{ALB_ID}_20261019T1100Z_p60_cloudwatch',
])
@pytest.mark.parametrize('use_cache', ['latest', 'explicit'])
def test_use_cache_resolves_old_and_new_names(cache_root, monkeypatch, capsys, folder, use_cache):
    session = _make_session(cache_root, folder)
    ran = _stub_cli(monkeypatch)
    value = folder if use_cache == 'explicit' else 'latest'
    code = _run_cli(['--lb-type', 'alb_access', '--lb-name', 'app/my-alb/abc123',
                     '--use-cache', value, '--report', '1'])
    out = capsys.readouterr().out
    assert code == 0
    assert ran == [str(session)]
    # The identifier check against --lb-name works for both name formats.
    assert 'does not match the cached' not in out


def test_use_cache_new_name_lb_name_mismatch_warns(cache_root, monkeypatch, capsys):
    _make_session(cache_root, f'alb-access-logs_{ALB_ID}_20261019T1100Z_p15_s3')
    _stub_cli(monkeypatch)
    code = _run_cli(['--lb-type', 'alb_access', '--lb-name', 'app/other-alb/zzz',
                     '--use-cache', 'latest', '--report', '1'])
    assert code == 0
    assert 'does not match the cached' in capsys.readouterr().out


def test_use_cache_latest_ignores_partial(cache_root, monkeypatch, capsys):
    old = _make_session(cache_root, f'alb-access-logs_{ALB_ID}_20261019T1100Z')
    partial = _make_session(
        cache_root, f'alb-access-logs_{ALB_ID}_20261020T1100Z_p15_s3' + PARTIAL)
    # Make the .partial the most recently modified folder.
    os.utime(old, (1, 1))
    os.utime(partial, None)
    ran = _stub_cli(monkeypatch)
    code = _run_cli(['--lb-type', 'alb_access', '--lb-name', 'my-alb',
                     '--use-cache', 'latest', '--report', '1'])
    assert code == 0
    assert ran == [str(old)]


def test_use_cache_explicit_partial_is_rejected(cache_root, monkeypatch, capsys):
    folder = f'alb-access-logs_{ALB_ID}_20261019T1100Z_p15_s3' + PARTIAL
    _make_session(cache_root, folder)
    _stub_cli(monkeypatch)
    code = _run_cli(['--lb-type', 'alb_access', '--lb-name', 'my-alb',
                     '--use-cache', folder, '--report', '1'])
    assert code == 1
    assert 'no cached session found' in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Permissions
# ---------------------------------------------------------------------------

@pytest.mark.skipif(sys.platform == 'win32', reason='POSIX permissions only')
def test_partial_and_final_dirs_are_owner_only(cache_root):
    partial_modes = []

    def side_effect(bucket, key, dest):
        partial_modes.append((os.path.basename(os.path.dirname(dest)),
                              _mode(os.path.dirname(dest))))
        _write_dest(bucket, key, dest)

    out_dir = _download_s3(_s3_client(side_effect))
    assert partial_modes
    for name, mode in partial_modes:
        assert name.endswith(PARTIAL)
        assert mode == 0o700
    assert _mode(out_dir) == 0o700
    assert _mode(cache_root) == 0o700


@pytest.mark.skipif(sys.platform == 'win32', reason='POSIX permissions only')
def test_cloudwatch_final_dir_is_owner_only(cache_root):
    logs = MagicMock()
    logs.filter_log_events.return_value = _cw_page(1)
    assert _mode(_download_cw(logs)) == 0o700


# ---------------------------------------------------------------------------
# CloudWatch download streams each page to disk (not collected in memory)
# ---------------------------------------------------------------------------

class _RecordingFile:
    """Stand-in for the gzip file: records lines as they are written."""

    def __init__(self):
        self.lines = []

    def write(self, text):
        self.lines.append(text)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_cloudwatch_writes_each_page_before_fetching_the_next(cache_root):
    recorder = _RecordingFile()
    written_before_request = []
    pages = [_cw_page(1, next_token='t1'), _cw_page(2, next_token='t2'), _cw_page(3)]

    def filter_log_events(**kwargs):
        # Record how many lines were already written when each page is requested.
        written_before_request.append(len(recorder.lines))
        return pages[len(written_before_request) - 1]

    logs = MagicMock()
    logs.filter_log_events.side_effect = filter_log_events

    def fake_gzip_open(path, mode, encoding=None):
        open(path, 'wb').close()  # so the finished folder holds the file
        return recorder

    with patch.object(downloader.gzip, 'open', side_effect=fake_gzip_open):
        out_dir = _download_cw(logs)

    # Page N's lines are already written before page N+1 is fetched.
    assert written_before_request == [0, 1, 2]
    assert recorder.lines == ['tls 2.0 line1\n', 'tls 2.0 line2\n', 'tls 2.0 line3\n']
    assert os.listdir(out_dir) == ['cloudwatch_logs_20261019T1100Z.log.gz']


def test_cloudwatch_streamed_file_contents_unchanged(cache_root):
    logs = MagicMock()
    logs.filter_log_events.side_effect = [_cw_page(1, next_token='t1'),
                                          _cw_page(2, next_token='t2'), _cw_page(3)]
    out_dir = _download_cw(logs)
    with gzip.open(os.path.join(out_dir, 'cloudwatch_logs_20261019T1100Z.log.gz'),
                   'rt', encoding='utf-8') as f:
        assert f.read() == 'tls 2.0 line1\ntls 2.0 line2\ntls 2.0 line3\n'


def test_cloudwatch_no_events_leaves_empty_folder(cache_root):
    logs = MagicMock()
    logs.filter_log_events.return_value = {'events': []}
    out_dir = _download_cw(logs)
    assert os.listdir(out_dir) == []
    assert not os.path.exists(out_dir + PARTIAL)


# ---------------------------------------------------------------------------
# S3 download errors outside botocore become a one-line AWSError
# ---------------------------------------------------------------------------

import boto3.exceptions  # noqa: E402


@pytest.mark.parametrize('exc', [
    boto3.exceptions.S3TransferFailedError('transfer failed'),
    boto3.exceptions.RetriesExceededError(Exception('timeout')),
    OSError(28, 'No space left on device'),
])
def test_s3_non_botocore_errors_are_aws_errors(cache_root, exc):
    with pytest.raises(downloader.AWSError) as raised:
        _download_s3(_s3_client(_interrupt_after_first(exc)))
    assert 'Log download from S3 failed' in str(raised.value)
    assert not _final_s3_dir(cache_root).exists()
    assert elb.discover_previous_sessions() == []
