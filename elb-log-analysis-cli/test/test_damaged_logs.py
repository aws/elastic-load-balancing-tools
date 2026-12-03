"""Damaged or unusual log files must never surface a stack trace to the user.

Covers two cases:
- Invalid UTF-8 bytes in log lines (client-supplied URLs and user agents can
  contain any bytes, and Windows would otherwise decode with its locale code
  page): every report module must read them without raising.
- A truncated .gz (e.g. an interrupted download): the CLI reports the failure
  in one line, keeps going with the remaining reports and exits 1.
"""

import gzip
import importlib
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import elb_log_analysis as elb  # noqa: E402
from elb_log_analysis import RunContext  # noqa: E402


# A line of bytes that is not valid UTF-8, plus a short, otherwise valid-looking line.
BAD_BYTES = b'\xff\xfe\xfa invalid \x80\x81 utf-8 "GET http://x/\xe9\xff HTTP/1.1"\n'

# Drill-down-only modules that are not in the CLI registries but read log files too.
_EXTRA_MODULES = [
    f'modules.alb_access_logs.alb_http_{code}_analysis'
    for code in ('400', '401', '403', '405', '408', '413', '414', '460', '463', '464',
                 '500', '501', '502', '503', '504', '505', '507', '561')
] + [
    f'modules.clb_access_logs.clb_http_{code}_analysis'
    for code in ('400', '405', '408', '502', '503', '504')
]
_GENERIC_MODULES = [
    'modules.alb_access_logs.alb_generic_code_breakdown',
    'modules.clb_access_logs.clb_generic_code_breakdown',
]


def _all_report_modules():
    mods = []
    for reports in elb.REPORTS_BY_TYPE.values():
        for _key, (_name, mod) in reports.items():
            mods.append(mod)
    mods += [importlib.import_module(name) for name in _EXTRA_MODULES]
    return mods


@pytest.fixture
def bad_bytes_dir(tmp_path):
    """A log directory holding both a gzip and a plain-text file of invalid UTF-8."""
    log_dir = tmp_path / 'logs'
    log_dir.mkdir()
    with gzip.open(log_dir / 'bad_10.0.0.1_20240315T1500Z_x.log.gz', 'wb') as f:
        f.write(BAD_BYTES * 3)
    (log_dir / 'bad_10.0.0.1_20240315T1500Z_x.log').write_bytes(BAD_BYTES * 3)
    return str(log_dir)


@pytest.mark.parametrize('mod', _all_report_modules(), ids=lambda m: m.__name__.split('.')[-1])
def test_invalid_utf8_does_not_raise(mod, bad_bytes_dir):
    mod.run(bad_bytes_dir, RunContext(interactive=False))


@pytest.mark.parametrize('name', _GENERIC_MODULES)
def test_generic_breakdown_invalid_utf8_does_not_raise(name, bad_bytes_dir):
    importlib.import_module(name).run(bad_bytes_dir, '500', RunContext(interactive=False))


@pytest.fixture
def truncated_gz_dir(tmp_path):
    """An ALB access log folder whose only file is a truncated gzip stream."""
    log_dir = tmp_path / 'alb-access-logs_app.my-alb.abc_20240315T1500Z'
    log_dir.mkdir()
    full = gzip.compress(b'h2 2024-03-15T14:55:00.000000Z app/my-alb/abc 192.0.2.4:1234\n' * 500)
    (log_dir / 'x_10.0.0.1_20240315T1500Z_y.log.gz').write_bytes(full[: len(full) // 2])
    return log_dir


def test_run_report_contains_truncated_gz(truncated_gz_dir, capsys):
    mod = elb.ALB_ACCESS_LOGS['1'][1]
    ok = elb._run_report(mod, mod.TITLE, str(truncated_gz_dir), RunContext(interactive=False))
    out = capsys.readouterr().out
    assert ok is False
    assert f'Report "{mod.TITLE}" failed' in out
    assert 'Traceback' not in out


def test_scripted_run_continues_and_exits_1(truncated_gz_dir, monkeypatch, capsys):
    """One report fails on the damaged file; the others still run; exit code is 1."""
    monkeypatch.setattr(elb, 'CACHE_DIR', str(truncated_gz_dir.parent))
    ran = []
    reports = elb.ALB_ACCESS_LOGS
    first_key = next(iter(reports))
    for key, (_name, mod) in reports.items():
        if key != first_key:
            monkeypatch.setattr(mod, 'run',
                                lambda log_dir, run_context, _k=key: ran.append(_k))

    with pytest.raises(SystemExit) as exc:
        elb.cli(['--lb-type', 'alb_access', '--lb-name', 'my-alb',
                 '--use-cache', truncated_gz_dir.name, '--report', 'all'])

    out = capsys.readouterr().out
    assert exc.value.code == 1
    assert len(ran) == len(reports) - 1
    assert '1 of' in out and 'report(s) failed' in out
    assert 'Traceback' not in out
