"""Tests that over-time reports skip log lines whose timestamp is malformed.

A line with a 16+ character timestamp field that is not a real timestamp (for
example a line garbled by reading a damaged file with errors='replace') must be
skipped like a line with too few fields, instead of making pd.to_datetime raise
and stopping the whole report.
"""

import gzip
import importlib
import os
import pkgutil
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import pytest  # noqa: E402

import modules.alb_access_logs  # noqa: E402
import modules.clb_access_logs  # noqa: E402
from elb_log_analysis import REPORTS_BY_TYPE, RunContext  # noqa: E402
from modules.parser_common import minute_key  # noqa: E402
from modules.alb_access_logs import alb_generic_code_breakdown  # noqa: E402
from modules.clb_access_logs import clb_generic_code_breakdown  # noqa: E402
from test_alb_access_logs import _make_alb_entry  # noqa: E402
from test_alb_connection_logs import _make_conn_entry  # noqa: E402
from test_alb_health_check_logs import _make_hc_entry  # noqa: E402
from test_clb_access_logs import _make_clb_entry  # noqa: E402
from test_nlb_access_logs import _make_nlb_entry  # noqa: E402


# 16+ characters, shaped like a timestamp, but not one.
BAD_TS = 'XXXX-XX-XXTXX:XX:XX.000000Z'
BAD_NLB_TS = 'XXXX-XX-XXTXX:XX:XX'
NON_INTERACTIVE = RunContext(interactive=False)


# ---------------------------------------------------------------------------
# minute_key
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('ts, expected', [
    ('2024-03-15T14:55:00.123456Z', '2024-03-15T14:55'),
    ('2024-03-15T14:55:00', '2024-03-15T14:55'),
    ('2024-03-15T14:55', '2024-03-15T14:55'),
])
def test_minute_key_accepts_valid_timestamps(ts, expected):
    assert minute_key(ts) == expected


@pytest.mark.parametrize('ts', [
    'garbage-garbage-garbage',
    '2024-13-xxT14:55:00',
    BAD_TS,
    '',
    '2024-03-15',
    '2024-03-15T14:5',
    '2024-03-1\ufffdT14:55:00.123456Z',
])
def test_minute_key_rejects_malformed_timestamps(ts):
    assert minute_key(ts) is None


# ---------------------------------------------------------------------------
# Log directory builders: a few valid lines plus one line whose timestamp
# field(s) are replaced by a non-timestamp.
# ---------------------------------------------------------------------------

def _write_gz(log_dir, lines):
    log_dir.mkdir()
    with gzip.open(log_dir / 'test_log.log.gz', 'wt') as f:
        f.write('\n'.join(lines) + '\n')
    return str(log_dir)


def _write_plain(log_dir, lines):
    log_dir.mkdir()
    (log_dir / 'test_log.log').write_text('\n'.join(lines) + '\n')
    return str(log_dir)


def _alb_lines(code='200', count=3, bad=True):
    """ALB-generated access log lines for `code`, plus one malformed line.

    The bad line has both `time` and `request_creation_time` replaced, since
    some reports key their over-time table on request_creation_time.
    """
    kwargs = dict(elb_status=code, tgt_status='-', target='-')
    lines = [
        _make_alb_entry(timestamp=f'2024-03-15T14:5{i}:00.123456Z',
                        rct_val=f'2024-03-15T14:5{i}:00.000000Z', **kwargs)
        for i in range(count)
    ]
    if bad:
        lines.insert(1, _make_alb_entry(timestamp=BAD_TS, rct_val=BAD_TS, **kwargs))
    return lines


def _clb_lines(code='200', count=3, bad=True):
    lines = [
        _make_clb_entry(timestamp=f'2024-03-15T14:5{i}:00.123456Z',
                        elb_status=code, back_status=code)
        for i in range(count)
    ]
    if bad:
        lines.insert(1, _make_clb_entry(timestamp=BAD_TS, elb_status=code, back_status=code))
    return lines


def _conn_lines(count=3, bad=True):
    lines = [
        _make_conn_entry(timestamp=f'2024-03-15T14:5{i}:00.123456Z',
                         verify_status='Failed:UnmappedConnectionError' if i == 0 else 'Success')
        for i in range(count)
    ]
    if bad:
        lines.insert(1, _make_conn_entry(timestamp=BAD_TS, verify_status='Failed:UnmappedConnectionError'))
    return lines


def _hc_lines(count=3, bad=True):
    lines = [
        _make_hc_entry(timestamp=f'2024-03-15T14:5{i}:00.123456Z',
                       status='FAIL' if i == 0 else 'PASS',
                       status_code='500' if i == 0 else '200',
                       reason='ResponseCodeMismatch' if i == 0 else '-')
        for i in range(count)
    ]
    if bad:
        lines.insert(1, _make_hc_entry(timestamp=BAD_TS, status='FAIL', status_code='500',
                                       reason='ResponseCodeMismatch'))
    return lines


def _nlb_lines(count=3, bad=True):
    """NLB lines; the bad line has both `time` and tls_connection_creation_time replaced."""
    lines = [_make_nlb_entry(timestamp=f'2024-03-15T14:5{i}:00') for i in range(count)]
    if bad:
        bad_line = _make_nlb_entry(timestamp=BAD_NLB_TS)
        # tls_connection_creation_time is the last field written by the helper.
        bad_line = bad_line.rsplit(' ', 1)[0] + ' ' + BAD_NLB_TS
        lines.insert(1, bad_line)
    return lines


def _build_dir(log_type, tmp_path, bad=True, valid_count=3):
    if log_type == 'alb_access':
        return _write_gz(tmp_path / 'alb-access-logs_app.test-alb.abc123_20240315T1500Z',
                         _alb_lines(count=valid_count, bad=bad))
    if log_type == 'clb_access':
        return _write_plain(tmp_path / 'clb-access-logs_test-clb_20240315T1500Z',
                            _clb_lines(count=valid_count, bad=bad))
    if log_type == 'alb_connection':
        return _write_gz(tmp_path / 'alb-connection-logs_app.test-alb.abc123_20240315T1500Z',
                         _conn_lines(count=valid_count, bad=bad))
    if log_type == 'alb_health_check':
        return _write_gz(tmp_path / 'alb-health-check-logs_app.test-alb.abc123_20240315T1500Z',
                         _hc_lines(count=valid_count, bad=bad))
    if log_type == 'nlb_access':
        return _write_gz(tmp_path / 'nlb-access-logs_net.test-nlb.abc123_20240315T1500Z',
                         _nlb_lines(count=valid_count, bad=bad))
    raise ValueError(log_type)


# ---------------------------------------------------------------------------
# Registered reports
# ---------------------------------------------------------------------------

_REGISTERED = [
    pytest.param(log_type, mod, id=f'{log_type}-{mod.__name__.rsplit(".", 1)[-1]}')
    for log_type, reports in REPORTS_BY_TYPE.items()
    for _key, (_title, mod) in reports.items()
]


@pytest.mark.parametrize('log_type, mod', _REGISTERED)
def test_registered_report_skips_malformed_timestamp(log_type, mod, tmp_path):
    log_dir = _build_dir(log_type, tmp_path)
    mod.run(log_dir, NON_INTERACTIVE)


# Modules that keep a malformed line in their non-time tables and only leave it
# out of the over-time table. With nothing but malformed lines the over-time
# table is empty, which must not raise either.
_PARTIAL = [
    ('alb_access', 'modules.alb_access_logs.alb_response_codes'),
    ('alb_access', 'modules.alb_access_logs.alb_latency_analysis'),
    ('clb_access', 'modules.clb_access_logs.clb_response_codes'),
    ('clb_access', 'modules.clb_access_logs.clb_latency_analysis'),
    ('alb_connection', 'modules.alb_connection_logs.alb_conn_tls_handshake_latency'),
    ('alb_health_check', 'modules.alb_health_check_logs.alb_hc_failure_rate_over_time'),
    ('alb_health_check', 'modules.alb_health_check_logs.alb_hc_latency'),
    ('nlb_access', 'modules.nlb_access_logs.nlb_front_end_imbalance'),
]


@pytest.mark.parametrize('log_type, mod_name', _PARTIAL,
                         ids=[name.rsplit('.', 1)[-1] for _t, name in _PARTIAL])
def test_only_malformed_timestamps_do_not_raise(log_type, mod_name, tmp_path):
    log_dir = _build_dir(log_type, tmp_path, valid_count=0)
    importlib.import_module(mod_name).run(log_dir, NON_INTERACTIVE)


def test_response_codes_still_counts_malformed_line(tmp_path, capsys):
    """The malformed line is left out of the over-time table only."""
    from modules.alb_access_logs import alb_response_codes
    log_dir = _build_dir('alb_access', tmp_path)
    alb_response_codes.run(log_dir, NON_INTERACTIVE)
    full = capsys.readouterr().out
    # Only look at this report, not the drill-down reports it runs afterwards.
    out = full.split('ALB-Generated Response Codes Over Time', 1)[1].split('=' * 60, 1)[0]
    # Status code pair table: 3 valid lines + 1 malformed line, all 200 / '-'.
    assert re.search(r'^\|\s*200\s*\|\s*-\s*\|\s*4\s*\|', full, re.M)
    # Over-time table: only the 3 valid lines, one per minute.
    assert len(re.findall(r'^\| 2024-03-15T14:5\d \|\s*1 \|$', out, re.M)) == 3


def test_clb_response_codes_still_counts_malformed_line(tmp_path, capsys):
    """The malformed line still counts in the CLB status code pair table."""
    from modules.clb_access_logs import clb_response_codes
    clb_response_codes.run(_build_dir('clb_access', tmp_path), NON_INTERACTIVE)
    out = capsys.readouterr().out
    assert re.search(r'^\|\s*200\s*\|\s*200\s*\|\s*4\s*\|', out, re.M)


def test_nlb_front_end_imbalance_still_counts_malformed_line(tmp_path, capsys):
    """The malformed line still counts in the per-endpoint total."""
    from modules.nlb_access_logs import nlb_front_end_imbalance
    nlb_front_end_imbalance.run(_build_dir('nlb_access', tmp_path), NON_INTERACTIVE)
    assert 'New TLS Connections by Endpoint (4 total)' in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Drill-down-only HTTP analysis modules and the generic code breakdowns
# ---------------------------------------------------------------------------

def _http_modules(package):
    names = sorted(
        info.name for info in pkgutil.iter_modules(package.__path__)
        if '_http_' in info.name and info.name.endswith('_analysis')
    )
    return [importlib.import_module(f'{package.__name__}.{name}') for name in names]


def _code_of(mod):
    # e.g. modules.alb_access_logs.alb_http_401_analysis -> '401'
    return mod.__name__.rsplit('.', 1)[1].split('_')[2]


# Modules that print each section as '<title> (<N> errors)'.
_PRINTS_ERROR_TOTAL = {
    'alb_http_400_analysis', 'alb_http_500_analysis', 'alb_http_502_analysis',
    'alb_http_503_analysis', 'alb_http_504_analysis',
    'clb_http_400_analysis', 'clb_http_405_analysis', 'clb_http_408_analysis',
    'clb_http_502_analysis', 'clb_http_503_analysis', 'clb_http_504_analysis',
}


@pytest.mark.parametrize('mod', _http_modules(modules.alb_access_logs),
                         ids=lambda m: m.__name__.rsplit('.', 1)[-1])
def test_alb_http_analysis_skips_malformed_timestamp(mod, tmp_path, capsys):
    log_dir = _write_gz(tmp_path / 'alb-access-logs_app.test-alb.abc123_20240315T1500Z',
                        _alb_lines(code=_code_of(mod)))
    mod.run(log_dir, NON_INTERACTIVE)
    if mod.__name__.rsplit('.', 1)[-1] in _PRINTS_ERROR_TOTAL:
        assert '(3 errors)' in capsys.readouterr().out


@pytest.mark.parametrize('mod', _http_modules(modules.clb_access_logs),
                         ids=lambda m: m.__name__.rsplit('.', 1)[-1])
def test_clb_http_analysis_skips_malformed_timestamp(mod, tmp_path, capsys):
    log_dir = _write_plain(tmp_path / 'clb-access-logs_test-clb_20240315T1500Z',
                           _clb_lines(code=_code_of(mod)))
    mod.run(log_dir, NON_INTERACTIVE)
    if mod.__name__.rsplit('.', 1)[-1] in _PRINTS_ERROR_TOTAL:
        assert '(3 errors)' in capsys.readouterr().out


def test_alb_generic_code_breakdown_skips_malformed_timestamp(tmp_path, capsys):
    log_dir = _write_gz(tmp_path / 'alb-access-logs_app.test-alb.abc123_20240315T1500Z',
                        _alb_lines(code='404'))
    alb_generic_code_breakdown.run(log_dir, '404', NON_INTERACTIVE)
    assert '(3 responses)' in capsys.readouterr().out


def test_clb_generic_code_breakdown_skips_malformed_timestamp(tmp_path, capsys):
    log_dir = _write_plain(tmp_path / 'clb-access-logs_test-clb_20240315T1500Z',
                           _clb_lines(code='404'))
    clb_generic_code_breakdown.run(log_dir, '404', NON_INTERACTIVE)
    assert '(3 responses)' in capsys.readouterr().out
