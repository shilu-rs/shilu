"""Resolve unambiguous calendar expressions using the session's civil time."""
import re
from calendar import monthrange
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from threading import Lock
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from ._validation import invalid_if
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_PERIODS = {"大前天": ("day", -3), "前天": ("day", -2), "昨天": ("day", -1), "今天": ("day", 0), "上周": ("week", -1),
            "本周": ("week", 0), "上个月": ("month", -1), "本月": ("month", 0), "上季度": ("quarter", -1), "本季度": ("quarter", 0), "去年": ("year", -1), "今年": ("year", 0)}
_ALIASES = {"day before yesterday": "前天", "yesterday": "昨天", "today": "今天", "last week": "上周", "this week": "本周",
            "last month": "上个月", "this month": "本月", "last quarter": "上季度", "this quarter": "本季度", "last year": "去年", "this year": "今年"}
_WEEKDAYS = "一二三四五六日"
_MONTHS = "january february march april may june july august september october november december".split()
_MONTH_NUMBERS = {name[:3]: i for i, name in enumerate(_MONTHS, 1)}
_EN_WEEKDAYS = "monday|tuesday|wednesday|thursday|friday|saturday|sunday"
_EN_START, _EN_END = r"(?<![A-Za-z0-9_])", r"(?![A-Za-z0-9_])"
_CHINESE_NUMBERS = dict(zip("一二三四五六七八九两", (*range(1, 10), 2), strict=True))
_COUNT = r"(?:\d{1,4}|[一二三四五六七八九两]十[一二三四五六七八九]?|十[一二三四五六七八九]?|[一二三四五六七八九两])"
_PHRASE = re.compile(r"(?<!\d)(?P<year>\d{4})\s*年\s*(?P<month>\d{1,2})\s*月" rf"|{_EN_START}(?P<named_month>{'|'.join(_MONTHS)})\s+(?P<calendar_year>[1-9]\d{{3}}){_EN_END}"
                     rf"|(?P<quarter_year>去年|今年|{_EN_START}(?:last|this)\s+year)(?:的|['’]s)?\s*[QＱ]\s*(?P<quarter>\d+){_EN_END}"
                     rf"|{_EN_START}Q(?P<en_quarter>\d+)\s+(?:of\s+)?(?P<en_quarter_year>(?:last|this)\s+year){_EN_END}"
                     r"|(?P<week>上周|本周)(?P<weekday>[一二三四五六日天])" rf"|{_EN_START}(?P<en_week>last|this)\s+(?P<en_weekday>{_EN_WEEKDAYS}){_EN_END}"
                     r"|(?P<month_part>上个月|本月)(?P<part>初|底|末)" rf"|{_EN_START}(?P<en_part>early|late|start\s+of|end\s+of)\s+(?P<en_month>(?:last|this)\s+month){_EN_END}"
                     rf"|(?:最近|(?<![附近接将靠不临逼亲拉贴趋])近)(?P<count>{_COUNT})\s*(?P<unit>个月|天|周(?!年))"
                     rf"|{_EN_START}(?:last|past|recent)\s+(?P<en_count>\d{{1,4}})\s+(?P<en_unit>days?|weeks?|months?){_EN_END}"
    rf"|(?P<period>{'|'.join(_PERIODS)})" rf"|{_EN_START}(?P<en_period>day\s+before\s+yesterday|yesterday|today|(?:last|this)\s+(?:week|month|quarter|year)){_EN_END}"
                     rf"|(?P<future>明天|后天|下周|下个月|下季度|明年|{_EN_START}(?:tomorrow|next\s+(?:week|month|quarter|year)){_EN_END})", re.IGNORECASE)
_OPEN_START = re.compile(r"(?:从|(?<!来)自|截至|截止到|不是|排除|除了|"
                         r"\b(?:since|until|before|after|not|except|excluding|early|late|mid|middle\s+of|start\s+of|end\s+of|beginning\s+of)\s+)\s*$", re.IGNORECASE)
_OPEN_END = re.compile(r"\s*(?:以来|之前|之后|以前|以后|之间|左右|前后|前|后|起(?:\W|$|算)|(?:到|至)(?:今|现在|\s*\d)|" r"\b(?:ago|onwards?|through|until|of)\b)", re.IGNORECASE)
_UNSUPPORTED_SUFFIX = re.compile(r"\s*(?:(?:的\s*)?[QＱ]\s*[\d一二三四]|周末|星期|[初末底中]|[上中下]旬|" r"上半年|下半年|年底|季度末|"
                                 r"(?:的\s*)?(?:第\s*)?[\d零〇一二两三四五六七八九十廿卅]+\s*(?:年|季|月|周|日|天|号))", re.IGNORECASE)

@dataclass(frozen=True, slots=True)
class RelativeTimeWindow:
    """A half-open interval of integer UTC microseconds since the Unix epoch."""
    matched_text: str
    start_utc_us: int
    end_utc_us: int
    tz_name: str
    confidence: float
    source: str = "regex"

def _shift_month(day: date, months: int) -> date:
    year, month = divmod(day.year * 12 + day.month - 1 + months, 12)
    month += 1
    return date(year, month, min(day.day, monthrange(year, month)[1]))

def _number(text: str) -> int:
    if text.isdecimal(): return int(text)
    tens, separator, units = text.partition("十")
    return 10 * _CHINESE_NUMBERS.get(tens, 1) + _CHINESE_NUMBERS.get(units, 0) if separator else _CHINESE_NUMBERS[text]

def _calendar_period(day: date, unit: str, offset: int) -> tuple[date, date]:
    if unit in ("day", "week"):
        period = timedelta(days=1 if unit == "day" else 7)
        start = day + offset * period - timedelta(days=day.weekday() if unit == "week" else 0)
        return start, start + period
    months = {"year": 12, "quarter": 3}.get(unit, 1)
    first = day.replace(month=(day.month - 1) // months * months + 1, day=1)
    start = _shift_month(first, months * offset)
    return start, _shift_month(start, months)
def _english(phrase: str) -> str: return " ".join(phrase.lower().split())
def _calendar_bounds(match: re.Match, day: date) -> tuple[date, date]:
    if match["named_month"] or match["year"]:
        year = int(match["year"] or match["calendar_year"])
        month = int(match["month"]) if match["month"] else _MONTH_NUMBERS[match["named_month"][:3].casefold()]
        first = date(year, month, 1)
        return first, _shift_month(first, 1)
    if quarter_year := match["quarter_year"] or match["en_quarter_year"]:
        quarter = int(match["quarter"] or match["en_quarter"])
        invalid_if(quarter not in (1, 2, 3, 4), "invalid quarter")
        previous = _english(quarter_year) in {"去年", "last year"}
        first = date(day.year - previous, quarter * 3 - 2, 1)
        return first, _shift_month(first, 3)
    if match["weekday"] or match["en_weekday"]:
        if match["weekday"]: week, weekday = match["week"], _WEEKDAYS.index(match["weekday"].replace("天", "日"))
        else:
            week = _ALIASES[_english(match["en_week"]) + " week"]
            weekday = _EN_WEEKDAYS.split("|").index(_english(match["en_weekday"]))
        monday, _ = _calendar_period(day, *_PERIODS[week])
        start = monday + timedelta(days=weekday)
        return start, start + timedelta(days=1)
    if match["part"] or match["en_part"]:
        month = match["month_part"] or _ALIASES[_english(match["en_month"])]
        start, end = _calendar_period(day, *_PERIODS[month])
        part = match["part"] or _english(match["en_part"])
        if part in {"初", "early", "start of"}: return start, start + timedelta(days=10)
        return end - timedelta(days=10), end
    period = match["period"] or _ALIASES[_english(match["en_period"])]
    return _calendar_period(day, *_PERIODS[period])

def parse_timestamp_us(value, *, packet=False) -> int | None:
    """Memo integers are microseconds; legacy packet numbers may be seconds."""
    if value is None or (not packet and isinstance(value, int)): return value
    if packet and isinstance(value, (int, float)):
        n = int(value)
        return (n if abs(n) >= 10**14 else n * 1_000_000) or None
    if not (raw := str(value).strip()): return None
    if not packet and raw.isdigit():
        n = int(raw)
        return n * 1_000_000 if n < 10**10 else n
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if not packet and dt.tzinfo is None: dt = dt.replace(tzinfo=UTC)
        return int(dt.timestamp() * 1_000_000)
    except ValueError:
        if not packet: raise
        return None
def _utc_us(stamp: datetime) -> int: return (stamp.astimezone(UTC) - _EPOCH) // timedelta(microseconds=1)
_TEXT2DATE_PARSER, _TEXT2DATE_LOCK = None, Lock()
_TEXT2DATE_UNAVAILABLE = object()
_BUSINESS_NUMBER_GUARD = re.compile(r"(?:" r"\b(?:20\d{2}|19\d{2})\s*(?:预算|年度?(?:规划|目标|复盘)|目标|财年|版|版本)"
    r"|\b(?:FY\s*\d{2,4}|\d{2,4}\s*财年)" r"|\b\d{3,6}\s*(?:版|版本)" r"|\bv\d+(?:\.\d+){1,}\b" r"|\bD-\d{8}-\d+\b|\b[A-Z][A-Z0-9-]{5,}\d{3,}\b" r"|(?<!\d)\d{6}(?!\d)"
    r"|\d{3,4}\s*(?:沟通会|会议|会|签批|文件|附件)(?:\.[A-Za-z0-9]+)?" r"|\d{3,4}(?:\.[A-Za-z0-9]{1,8})\b" r"|(?<!\d)\d+(?:天|件|元|g|kg|毫升|ml|斤|盒|箱)(?!\w)" r")", re.IGNORECASE)
_DATE_SCOPE_GUARD = re.compile(r"(?:截至|截止|不是|排除|除了|之前|之后|以前|以后|以来|起|春节前|\b(?:before|after|until|since|except|excluding|ago|onwards?)\b)", re.IGNORECASE)
_MODEL_CANDIDATE = re.compile(r"(?:上半年|下半年|第[一二三四1-4]季度|季度末|年底|前(?:一|两|[0-9一二三四五六七八九十]+)周|近半年|" r"[一二三四五六七八九十两0-9]+个月前|前年|大前年|春节|中秋|国庆|元旦|双十一|\bQ[1-4]\b)", re.IGNORECASE)
_INVALID_QUARTER = re.compile(r"(?:Q\s*(?:0|[5-9]|[1-9][0-9]+)|第\s*[0-9])", re.IGNORECASE)

def _text2date_parser():
    """Load the optional parser once, keeping an unavailable install fail-open."""
    global _TEXT2DATE_PARSER
    if _TEXT2DATE_PARSER is not None: return None if _TEXT2DATE_PARSER is _TEXT2DATE_UNAVAILABLE else _TEXT2DATE_PARSER
    with _TEXT2DATE_LOCK:
        if _TEXT2DATE_PARSER is None:
            try:
                from text2date import Parser
                _TEXT2DATE_PARSER = Parser()
            except Exception: _TEXT2DATE_PARSER = _TEXT2DATE_UNAVAILABLE
    return None if _TEXT2DATE_PARSER is _TEXT2DATE_UNAVAILABLE else _TEXT2DATE_PARSER

def _time_window(phrase, now, start, end, confidence=1.0, source="regex"):
    start_us, end_us = _utc_us(start), _utc_us(end)
    if start_us < end_us:
        zone = getattr(now.tzinfo, "key", None) or now.tzname() or str(now.tzinfo)
        return RelativeTimeWindow(phrase, start_us, end_us, zone, confidence, source)

def _guarded_model_window(query: str, now: datetime) -> RelativeTimeWindow | None:
    """Resolve one closed model range after masking known numeric false positives."""
    if _INVALID_QUARTER.search(query) or _DATE_SCOPE_GUARD.search(query): return None
    sanitized = _BUSINESS_NUMBER_GUARD.sub(" ", query).strip()
    if not sanitized or not _MODEL_CANDIDATE.search(sanitized): return None
    parser = _text2date_parser()
    if parser is None: return None
    try:
        try: candidate, = parser.parse(sanitized, now, getattr(now.tzinfo, "key", "UTC"))
        except TypeError: candidate, = parser.parse(sanitized, reference_date=now)
        start, end = candidate.start, candidate.end
        if isinstance(start, date) and isinstance(end, date) and start <= end:
            return _time_window(query, now, datetime.combine(start, time.min, now.tzinfo),
                                datetime.combine(end + timedelta(days=1), time.min, now.tzinfo), 0.85, "hs-date-1")
    except Exception: return None

def parse_relative_time(query: str, now: datetime, *, use_model: bool = True) -> RelativeTimeWindow | None:
    """Resolve one civil period or rolling range. Reject ambiguous clocks and DST gaps."""
    if not isinstance(query, str) or now.tzinfo is None or now.utcoffset() is None: return None
    matches = _PHRASE.finditer(query)
    match = next(matches, None)
    if match is None or match["future"] or next(matches, None) is not None:
        return _guarded_model_window(query, now) if use_model else None
    prefix, suffix = query[: match.start()], query[match.end() :]
    if _OPEN_START.search(prefix) or _OPEN_END.match(suffix) or _UNSUPPORTED_SUFFIX.match(suffix):
        return _guarded_model_window(query, now) if use_model else None
    try:
        zone = now.tzinfo
        if hasattr(zone, "localize") and getattr(zone, "zone", None):
            # A localized pytz tzinfo carries the offset for one instant.
            zone = ZoneInfo(zone.zone)
        civil_clock = now.astimezone(UTC).astimezone(zone)
        if civil_clock.replace(tzinfo=None) != now.replace(tzinfo=None):
            return None  # The supplied wall clock falls inside a skipped interval.
        now = civil_clock
        if text := match["count"] or match["en_count"]:
            count, unit = _number(text), match["unit"] or match["en_unit"].lower().rstrip("s")
            if unit in {"month", "个月"}:
                day = _shift_month(now.date(), -count)
                start = datetime.combine(day, now.timetz().replace(fold=0))
            else:
                days = count * 7 if unit in {"week", "周"} else count
                start = now - timedelta(days=days)
            if start.utcoffset() != start.replace(fold=1).utcoffset(): return None
            end = now
        else:
            start_day, end_day = _calendar_bounds(match, now.date())
            start = datetime.combine(start_day, time.min, now.tzinfo)
            end = datetime.combine(end_day, time.min, now.tzinfo)
        return _time_window(match[0], now, start, end)
    except (OverflowError, ValueError, ZoneInfoNotFoundError):
        return _guarded_model_window(query, now) if use_model else None
