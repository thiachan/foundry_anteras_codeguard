"""Small helpers (no security-relevant code)."""
import datetime


def now_iso() -> str:
    return datetime.datetime.utcnow().isoformat()


def money(cents: int) -> str:
    return f"{cents / 100:.2f}"
