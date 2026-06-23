from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime


APACHE_ACCESS_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>.*?) (?P<protocol>[^"]+)" '
    r'(?P<status>\d{3}) (?P<size>\S+) '
    r'"(?P<referrer>[^"]*)" "(?P<user_agent>[^"]*)"'
    r'(?: (?P<response_time>\S+))?\s*$'
)


@dataclass(frozen=True)
class ParsedLog:
    raw_line: str
    format_name: str
    event_timestamp: datetime | None = None
    raw_timestamp: str | None = None
    ip_address: str | None = None
    method: str | None = None
    path: str | None = None
    protocol: str | None = None
    status_code: int | None = None
    response_bytes: int | None = None
    referrer: str | None = None
    user_agent: str | None = None
    response_time_ms: int | None = None


def _optional_int(value: str | None) -> int | None:
    if value in {None, "-"}:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def parse_log_line(line: str) -> ParsedLog:
    raw_line = line.rstrip("\r\n")
    match = APACHE_ACCESS_RE.match(raw_line)
    if not match:
        return ParsedLog(raw_line=raw_line, format_name="generic")

    values = match.groupdict()
    raw_timestamp = values["timestamp"]
    try:
        event_timestamp = datetime.strptime(raw_timestamp, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        event_timestamp = None

    return ParsedLog(
        raw_line=raw_line,
        format_name="apache_access",
        event_timestamp=event_timestamp,
        raw_timestamp=raw_timestamp,
        ip_address=values["ip"],
        method=values["method"],
        path=values["path"],
        protocol=values["protocol"],
        status_code=_optional_int(values["status"]),
        response_bytes=_optional_int(values["size"]),
        referrer=values["referrer"],
        user_agent=values["user_agent"],
        response_time_ms=_optional_int(values["response_time"]),
    )
