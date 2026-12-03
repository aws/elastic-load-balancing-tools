"""Report helper-text links follow the '• Title - URL' convention.

Every bulleted link in a report module's source must have a title before the
URL, and example commands must not point at real third-party domains.
"""

import glob
import os
import re

import pytest

MODULES_DIR = os.path.join(os.path.dirname(__file__), '..', 'modules')
SOURCES = sorted(glob.glob(os.path.join(MODULES_DIR, '*', '*.py')))

# A bullet followed directly by a URL (no title).
_BARE_LINK = re.compile(r'•\s+https?://')
# A bullet with a URL must read '• <title> - <url>'.
_BULLET_WITH_URL = re.compile(r'•[^\n]*https?://')
_TITLED_LINK = re.compile(r'•\s+\S[^\n]*? - https?://')


def _ids(path):
    return os.path.relpath(path, MODULES_DIR)


@pytest.mark.parametrize('path', SOURCES, ids=_ids)
def test_bulleted_links_have_titles(path):
    with open(path, encoding='utf-8') as f:
        source = f.read()
    assert not _BARE_LINK.search(source), 'bulleted URL without a title'
    for line in _BULLET_WITH_URL.findall(source):
        assert _TITLED_LINK.search(line), f'not "• Title - URL": {line.strip()}'


@pytest.mark.parametrize('path', SOURCES, ids=_ids)
def test_no_real_example_domains(path):
    with open(path, encoding='utf-8') as f:
        assert 'fqdn.com' not in f.read()
