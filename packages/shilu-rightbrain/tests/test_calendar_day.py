from shilu_rightbrain.packetizer import _CALENDAR


def test_calendar_colloquial_day():
    for day in ("5月15号", "12月8日"):
        assert _CALENDAR.search("计划在"+day+"发布")
