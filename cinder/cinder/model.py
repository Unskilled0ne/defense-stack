from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    techniques: list[str]
    path: str | None = None
    line: int | None = None
    evidence: str | None = None
    detail: str | None = None
    tags: list[str] = field(default_factory=list)

    def key(self) -> tuple:
        return (SEVERITIES.index(self.severity), self.rule, self.path or "", self.line or 0)

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v not in (None, [])}


@dataclass
class Event:
    """One timeline row. ``ts`` is a Unix timestamp (UTC)."""

    ts: float
    source: str
    kind: str
    subject: str
    detail: str = ""

    def to_dict(self) -> dict:
        return asdict(self)
