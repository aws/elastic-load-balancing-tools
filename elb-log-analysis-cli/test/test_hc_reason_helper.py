"""The two health check failure reports must give the same advice per reason.

alb_hc_failure_summary and alb_hc_failure_rate_over_time each keep their own
REASON_HELPER so that every report module stays self-contained. This test makes
sure the two copies do not drift apart: update both when changing either one.
"""

from modules.alb_health_check_logs import alb_hc_failure_rate_over_time, alb_hc_failure_summary


def test_reason_helper_copies_match():
    assert alb_hc_failure_summary.REASON_HELPER == alb_hc_failure_rate_over_time.REASON_HELPER
