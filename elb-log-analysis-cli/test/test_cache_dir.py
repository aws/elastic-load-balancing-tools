"""Tests for the owner-only permissions on the local log cache directories."""

import os
import stat
import sys

import pytest

from downloader import _make_private_dir


# Permission bits are not enforced on Windows, where %TEMP% is already per-user.
pytestmark = pytest.mark.skipif(sys.platform == 'win32', reason='POSIX permissions only')


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def test_creates_root_and_session_dirs_owner_only(tmp_path):
    session = tmp_path / 'elb-log-analysis-cli' / 'alb-access-logs_app.my-alb.abc_20260916T1500Z'
    _make_private_dir(str(session))

    assert session.is_dir()
    assert _mode(session.parent) == 0o700
    assert _mode(session) == 0o700


def test_existing_root_is_reused(tmp_path):
    root = tmp_path / 'elb-log-analysis-cli'
    root.mkdir(mode=0o700)
    session = root / 'nlb-access-logs_net.my-nlb.abc_20260916T1500Z'

    # Must not raise when the cache root already exists.
    _make_private_dir(str(session))

    assert _mode(session) == 0o700
