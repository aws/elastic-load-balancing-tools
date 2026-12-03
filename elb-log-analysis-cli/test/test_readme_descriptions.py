"""Each registered report's DESCRIPTION must match its row in the README.

The description is printed at the top of every report and copied into the
README's "Available Reporting Modules" tables, so the two must not drift apart.
"""

import os
import re
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import elb_log_analysis as elb  # noqa: E402

README = os.path.join(os.path.dirname(__file__), '..', 'README.md')

# README section heading for each log type.
SECTIONS = {
    'clb_access': 'CLB Access Logs',
    'alb_access': 'ALB Access Logs',
    'alb_connection': 'ALB Connection Logs',
    'alb_health_check': 'ALB Health Check Logs',
    'nlb_access': 'NLB Access Logs',
}


def _normalise(text):
    return ' '.join(text.split())


def _readme_rows(log_type):
    with open(README, encoding='utf-8') as f:
        readme = f.read()
    section = readme.split(f'### {SECTIONS[log_type]}', 1)[1].split('\n### ', 1)[0]
    return {m.group(1).strip(): m.group(2).strip()
            for m in re.finditer(r'^\| ([^|]+) \| (.+) \|$', section, re.M)}


_REPORTS = [
    pytest.param(log_type, mod, id=f'{log_type}-{mod.TITLE}')
    for log_type, reports in elb.REPORTS_BY_TYPE.items()
    for _key, (_name, mod) in reports.items()
]


@pytest.mark.parametrize('log_type, mod', _REPORTS)
def test_description_matches_readme(log_type, mod):
    rows = _readme_rows(log_type)
    assert mod.TITLE in rows, f'{mod.TITLE} missing from README {SECTIONS[log_type]} table'
    assert _normalise(rows[mod.TITLE]) == _normalise(mod.DESCRIPTION)
