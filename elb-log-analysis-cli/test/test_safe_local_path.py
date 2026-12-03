"""Tests for rejecting unsafe S3 object names when downloading logs (path traversal)."""

import os
import sys
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import downloader  # noqa: E402
from downloader import _safe_local_path  # noqa: E402


ALB_ARN = 'arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/my-alb/abc123'
ALB_ID = 'app.my-alb.abc123'
PREFIX = 'AWSLogs/123456789012/elasticloadbalancing/eu-west-1/2026/10/19/'


@pytest.mark.parametrize('filename', [
    # ALB access log
    f'123456789012_elasticloadbalancing_eu-west-1_{ALB_ID}_20261019T1100Z_10.0.0.1_5j7kqx2a.log.gz',
    # CLB access log (plain text)
    '123456789012_elasticloadbalancing_eu-west-1_my-clb_20261019T1100Z_10.0.0.1_abc.log',
    # NLB access log
    '123456789012_elasticloadbalancing_eu-west-1_net.my-nlb.def456_20261019T1100Z_a1b2c3d4.log.gz',
    # ALB connection log
    f'conn_log_123456789012_elasticloadbalancing_eu-west-1_{ALB_ID}_20261019T1100Z_10.0.0.1_xyz.log.gz',
    # ALB health check log
    f'health_check_log_123456789012_elasticloadbalancing_eu-west-1_{ALB_ID}_20261019T1100Z_10.0.0.1_xyz.log.gz',
])
def test_real_elb_log_names_are_accepted(tmp_path, filename):
    dest = _safe_local_path(str(tmp_path), filename)
    assert dest == os.path.join(os.path.realpath(tmp_path), filename)


@pytest.mark.parametrize('filename', [
    '..\\..\\..\\Startup\\x_app.my-alb.abc123_20261019T1100Z_.bat',  # Windows traversal
    'C:\\Users\\Public\\x.log',                                         # Windows absolute path
    '../x.log',                                                          # POSIX traversal
    '..',
    '.hidden',
    '',
    'name with space.log',
    'x\x00.log',
])
def test_unsafe_names_are_rejected(tmp_path, filename):
    assert _safe_local_path(str(tmp_path), filename) is None


def test_download_skips_unsafe_keys(tmp_path, monkeypatch, capsys):
    """Unsafe keys inside the time window are skipped and counted; safe ones download."""
    monkeypatch.setattr(downloader.tempfile, 'gettempdir', lambda: str(tmp_path))

    good = f'123456789012_elasticloadbalancing_eu-west-1_{ALB_ID}_20261019T1100Z_10.0.0.1_good.log.gz'
    bad = f'..\\..\\..\\Startup\\x_{ALB_ID}_20261019T1100Z_.bat'

    s3 = MagicMock()
    s3.get_paginator.return_value.paginate.return_value = [
        {'Contents': [{'Key': PREFIX + good}, {'Key': PREFIX + bad}]},
    ]
    downloaded_to = []
    s3.download_file.side_effect = lambda bucket, key, dest: downloaded_to.append(dest)

    lb_info = {'lb_type': 'alb', 'arn': ALB_ARN, 'bucket': 'my-log-bucket',
               'prefix': '', 'log_type': 'access'}

    with patch.object(downloader.boto3, 'client', return_value=s3):
        out_dir = downloader.download_logs(lb_info, '2026-10-19T11:00:00', padding_minutes=5)

    out = capsys.readouterr().out
    # Files are written into the in-progress '<out_dir>.partial' folder, which
    # is renamed to out_dir once the download completes.
    root = os.path.realpath(out_dir + downloader.PARTIAL_SUFFIX)
    assert len(downloaded_to) == 1
    assert os.path.basename(downloaded_to[0]) == good
    assert all(os.path.commonpath([root, os.path.realpath(d)]) == root for d in downloaded_to)
    assert 'Skipped 1 object(s)' in out
    assert 'Downloaded 1 log file(s)' in out
