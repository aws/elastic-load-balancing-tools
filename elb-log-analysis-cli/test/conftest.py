"""Shared pytest fixtures for ELB Log Analysis tests."""

import os
import sys

import pytest

# Make the project folder importable (downloader, elb_log_analysis, modules)
# however pytest is started - from any directory, or as bare `pytest` - so a
# test file never depends on the working directory. pytest loads this file
# before collecting any test module.
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)


@pytest.fixture
def empty_log_dir(tmp_path):
    """Provides an empty directory (no log files)."""
    log_dir = tmp_path / "empty-logs"
    log_dir.mkdir()
    return str(log_dir)


@pytest.fixture(autouse=True)
def mock_input(monkeypatch):
    """Automatically mock input() so report pauses don't block tests."""
    monkeypatch.setattr("builtins.input", lambda *args, **kwargs: "")
