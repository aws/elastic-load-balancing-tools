"""Reports with no usable data pause in interactive mode, never in scripted mode.

Each module below prints a "no data" message and returns early when the logs
contain nothing it can use. Interactively that message must be followed by the
usual "Press Enter to go back to the report menu..." pause so it can be read;
non-interactively no input() may ever be reached.
"""

import gzip
import importlib

import pytest

from elb_log_analysis import RunContext

# module name -> log file extension it reads
MODULES = {
    'modules.alb_access_logs.alb_latency_analysis': '.log.gz',
    'modules.alb_access_logs.alb_payload_size': '.log.gz',
    'modules.alb_access_logs.alb_request_count_over_time': '.log.gz',
    'modules.alb_access_logs.alb_response_codes': '.log.gz',
    'modules.alb_access_logs.alb_target_distribution': '.log.gz',
    'modules.alb_access_logs.alb_time_range': '.log.gz',
    'modules.alb_health_check_logs.alb_hc_time_range': '.log.gz',
    'modules.alb_connection_logs.alb_conn_connection_count_over_time': '.log.gz',
    'modules.alb_connection_logs.alb_conn_time_range': '.log.gz',
    'modules.alb_connection_logs.alb_conn_tls_handshake_latency': '.log.gz',
    'modules.alb_connection_logs.alb_conn_top_talkers': '.log.gz',
    'modules.clb_access_logs.clb_backend_distribution': '.log',
    'modules.clb_access_logs.clb_latency_analysis': '.log',
    'modules.clb_access_logs.clb_payload_size': '.log',
    'modules.clb_access_logs.clb_request_count_over_time': '.log',
    'modules.clb_access_logs.clb_response_codes': '.log',
    'modules.clb_access_logs.clb_time_range': '.log',
    'modules.clb_access_logs.clb_top_talkers': '.log',
}
PAUSE = "\nPress Enter to go back to the report menu..."


def _junk_dir(tmp_path, ext):
    """A log directory with one log file that has no lines at all.

    An empty file is used (not junk text) because some counting reports only
    check that a line has enough fields for the one they read, so a junk line
    with a few words would be counted instead of reaching the no-data path.
    """
    log_dir = tmp_path / 'logs'
    log_dir.mkdir()
    path = log_dir / f'junk_10.0.0.1_20240315T1500Z_x{ext}'
    text = ''
    if ext.endswith('.gz'):
        with gzip.open(path, 'wt', encoding='utf-8') as f:
            f.write(text)
    else:
        path.write_text(text, encoding='utf-8')
    return str(log_dir)


def _short(name):
    return name.rsplit('.', 1)[-1]


@pytest.mark.parametrize('name', sorted(MODULES), ids=_short)
def test_interactive_pauses_on_no_data(name, tmp_path, monkeypatch):
    prompts = []
    monkeypatch.setattr('builtins.input', lambda prompt='': prompts.append(prompt) or '')
    importlib.import_module(name).run(_junk_dir(tmp_path, MODULES[name]), RunContext(interactive=True))
    assert prompts == [PAUSE]


@pytest.mark.parametrize('name', sorted(MODULES), ids=_short)
def test_noninteractive_never_prompts_on_no_data(name, tmp_path, monkeypatch):
    def fail(*a, **k):
        raise AssertionError('input() reached in non-interactive mode')
    monkeypatch.setattr('builtins.input', fail)
    importlib.import_module(name).run(_junk_dir(tmp_path, MODULES[name]), RunContext(interactive=False))
