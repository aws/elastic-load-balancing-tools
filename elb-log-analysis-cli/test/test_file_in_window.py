"""Tests for downloader._file_in_window log-file selection.

Covers the per-LB-type file span: ALB/NLB files cover 5 minutes up to the
end-time in their name, but CLB can emit every 5 or 60 minutes. A file must be
selected whenever its true coverage overlaps the requested window; using a
too-short span would wrongly discard a 60-minute CLB file for incidents that
fall earlier than the last few minutes of the hour.
"""

import os
import sys
from datetime import datetime, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from downloader import _file_in_window


def _dt(h, m):
    return datetime(2026, 9, 16, h, m, tzinfo=timezone.utc)


# A CLB access-log filename ending at 15:00Z. The identifier is the LB name.
CLB_FILE = "123456789012_elasticloadbalancing_eu-west-1_my-clb_20260916T1500Z_10.0.0.1_abc.log"
IDENT = "my-clb"


class TestFileInWindow:
    def test_identifier_mismatch_excluded(self):
        assert _file_in_window(CLB_FILE, "other-lb", _dt(14, 0), _dt(15, 0)) is False

    def test_unparseable_end_time_excluded(self):
        assert _file_in_window("no-timestamp-here.log", IDENT, _dt(14, 0), _dt(15, 0)) is False

    def test_5min_span_incident_late_in_hour_found(self):
        # Incident 14:50, window 14:35-15:05. The 15:00Z file (covers 14:55-15:00
        # under the default 5-min span) overlaps -> found. This case worked even
        # before the fix.
        assert _file_in_window(CLB_FILE, IDENT, _dt(14, 35), _dt(15, 5)) is True

    def test_5min_span_incident_early_in_hour_missed(self):
        # Regression guard (Case B): incident 14:10, window 13:55-14:25. With the
        # default 5-min span the 15:00Z file is treated as 14:55-15:00, which does
        # NOT overlap the window -> correctly excluded when span is 5. This is the
        # buggy behaviour for a 60-min CLB file, which the 60-min span below fixes.
        assert _file_in_window(CLB_FILE, IDENT, _dt(13, 55), _dt(14, 25),
                               file_span_minutes=5) is False

    def test_60min_span_incident_early_in_hour_found(self):
        # THE FIX: same early-in-hour incident, but with the CLB's real 60-min
        # interval the 15:00Z file covers 14:00-15:00 and overlaps 13:55-14:25.
        assert _file_in_window(CLB_FILE, IDENT, _dt(13, 55), _dt(14, 25),
                               file_span_minutes=60) is True

    def test_60min_span_incident_start_of_hour_found(self):
        # Incident 14:02, window 13:47-14:17. The 15:00Z file covers 14:00-15:00
        # and overlaps -> found with the 60-min span.
        assert _file_in_window(CLB_FILE, IDENT, _dt(13, 47), _dt(14, 17),
                               file_span_minutes=60) is True

    def test_60min_span_non_overlapping_window_excluded(self):
        # Window entirely before the file's coverage (11:00-11:30 vs 14:00-15:00)
        # -> excluded even with the 60-min span.
        assert _file_in_window(CLB_FILE, IDENT, _dt(11, 0), _dt(11, 30),
                               file_span_minutes=60) is False


def _clb_file(name):
    return f"123456789012_elasticloadbalancing_eu-west-1_{name}_20260916T1500Z_10.0.0.1_abc.log"


ALB_ID = "app.my-alb.50dc6c495c0c9188"
NLB_ID = "net.my-nlb.c6e77e28c25b2234"


class TestExactIdentifierMatch:
    """The LB part of the filename must equal the identifier, not just contain it."""

    @pytest.mark.parametrize("other", ["web-2", "web-prod", "old-web", "webapp"])
    def test_clb_name_does_not_match_similar_names(self, other):
        assert _file_in_window(_clb_file(other), "web", _dt(14, 50), _dt(15, 5)) is False

    def test_clb_exact_name_matches(self):
        assert _file_in_window(_clb_file("web"), "web", _dt(14, 50), _dt(15, 5)) is True

    def test_clb_name_does_not_match_region_fragment(self):
        # 'west' appears inside the region 'eu-west-1' but is not the LB part.
        assert _file_in_window(_clb_file("my-clb"), "west", _dt(14, 50), _dt(15, 5)) is False

    @pytest.mark.parametrize("filename, ident", [
        (f"123456789012_elasticloadbalancing_eu-west-1_{ALB_ID}_20260916T1500Z_10.0.0.1_abc.log.gz", ALB_ID),
        (f"conn_log_123456789012_elasticloadbalancing_eu-west-1_{ALB_ID}_20260916T1500Z_10.0.0.1_abc.log.gz", ALB_ID),
        (f"health_check_log_123456789012_elasticloadbalancing_eu-west-1_{ALB_ID}_20260916T1500Z_10.0.0.1_abc.log.gz", ALB_ID),
        (f"123456789012_elasticloadbalancing_eu-west-1_{NLB_ID}_20260916T1500Z_a1b2c3d4.log.gz", NLB_ID),
    ])
    def test_real_alb_nlb_filenames_still_match(self, filename, ident):
        assert _file_in_window(filename, ident, _dt(14, 50), _dt(15, 5)) is True

    def test_time_shaped_but_invalid_part_does_not_raise(self):
        # A 14-char 'T...Z' part that is not a real time must not raise.
        assert _file_in_window("x_web_ABCDEFGHTIJKLZ_y.log", "web", _dt(14, 50), _dt(15, 5)) is False
