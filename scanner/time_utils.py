"""Timestamp parsing and local display helpers for scan reports."""

from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

LOCAL_TIMEZONE_NAME = "Europe/Belgrade"


def parse_timestamp(value: str | datetime | None) -> datetime | None:
    """Parse ISO timestamps; legacy naive values are interpreted as UTC."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def local_timezone():
    """Return Belgrade's DST-aware timezone, or None when tzdata is unavailable."""
    try:
        return ZoneInfo(LOCAL_TIMEZONE_NAME)
    except ZoneInfoNotFoundError:
        return None


def timestamp_sort_key(value: str | datetime | None) -> datetime:
    """Sortable UTC timestamp; invalid or absent values sort before valid ones."""
    return parse_timestamp(value) or datetime.min.replace(tzinfo=timezone.utc)


def format_local_timestamp(value: str | datetime | None) -> str:
    """Format a stored timestamp in Belgrade time, with a UTC fallback."""
    parsed = parse_timestamp(value)
    if parsed is None:
        return "Unknown time"
    zone = local_timezone()
    if zone is None:
        return parsed.strftime("%Y-%m-%d %H:%M UTC (timezone data unavailable)")
    return parsed.astimezone(zone).strftime("%Y-%m-%d %H:%M %Z")
