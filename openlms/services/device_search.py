"""Gmail-style query language for the device inventory.

Supported syntax (values are case-insensitive; ``OR`` must be uppercase):

``core switch``
    Both terms must appear in any searchable text field (implicit AND).
``"core switch"``
    Exact phrase (substring, case-insensitive). Quotes may be escaped with ``\\``.
``name:core`` / ``ip:10.1.2.3`` / ``model:c2960`` / ...
    Restrict a term to one field. Values may be quoted, e.g. ``site:"North DC"``.
``-site:lab`` / ``-"core switch"`` / ``-(site:lab OR site:test)``
    Exclude a term, field filter, or group.
``(site:lab OR site:test) model:c2960``
    Grouping; ``OR`` binds looser than the implicit AND.
``is:up`` / ``is:managed`` / ``is:backed_up`` / ``is:never_backed_up`` / ``is:failing``
    Status, lifecycle state, or backup/failure predicates.
``has:backup`` / ``has:failures`` / ``has:serial`` / ``has:site`` / ...
    Devices where a field or condition is present.
``after:2026-12-01`` / ``before:2026-12-24``
    Last backup on/after or before a local calendar day (``YYYY-MM-DD``).
``newer_than:7d`` / ``older_than:30d``
    Last backup relative to now (units: ``h``, ``d``, ``w``, ``m``, ``y``).

Unrecognised ``keyword:value`` tokens are searched as literal text, matching
Gmail's behaviour for unknown operators. Malformed recognised filters match
nothing and emit a short note next to the search box; ``%`` and ``_`` are
always literal, never SQL wildcards.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import and_, false, func, not_, or_

from ..db import Device, utcnow
from .syslog import _timezone_offset

if TYPE_CHECKING:
    from sqlalchemy.sql.elements import ColumnElement

MAX_QUERY_LENGTH = 512
MAX_TOKENS = 120

# ---- searchable columns ---------------------------------------------------- #

TEXT_FIELDS: dict[str, Any] = {
    "name": Device.name,
    "mgmt_ip": Device.mgmt_ip,
    "platform": Device.platform,
    "model": Device.model,
    "serial": Device.serial,
    "os_version": Device.os_version,
    "os_image": Device.os_image,
    "role": Device.role,
    "location": Device.location,
    "site": Device.site,
    "state": Device.state,
    "status": Device.status,
    "source": Device.source,
    "driver": Device.driver,
}

FIELD_ALIASES: dict[str, str] = {
    "name": "name",
    "hostname": "name",
    "device": "name",
    "ip": "mgmt_ip",
    "mgmt_ip": "mgmt_ip",
    "mgmtip": "mgmt_ip",
    "address": "mgmt_ip",
    "model": "model",
    "serial": "serial",
    "sn": "serial",
    "version": "os_version",
    "os": "os_version",
    "os_version": "os_version",
    "osversion": "os_version",
    "ios": "os_version",
    "image": "os_image",
    "os_image": "os_image",
    "platform": "platform",
    "role": "role",
    "tier": "role",
    "site": "site",
    "location": "location",
    "status": "status",
    "state": "state",
    "source": "source",
    "driver": "driver",
}

_HAS_COLUMNS: dict[str, Any] = {
    "serial": TEXT_FIELDS["serial"],
    "model": TEXT_FIELDS["model"],
    "version": TEXT_FIELDS["os_version"],
    "os": TEXT_FIELDS["os_version"],
    "os_version": TEXT_FIELDS["os_version"],
    "image": TEXT_FIELDS["os_image"],
    "os_image": TEXT_FIELDS["os_image"],
    "role": TEXT_FIELDS["role"],
    "platform": TEXT_FIELDS["platform"],
    "site": TEXT_FIELDS["site"],
    "location": TEXT_FIELDS["location"],
}

_DATE_OPERATORS = frozenset({"after", "before", "newer_than", "older_than"})
_RESERVED_PREFIXES = frozenset(FIELD_ALIASES) | _DATE_OPERATORS | {"is", "has"}

_STATUS_VALUES = frozenset({"up", "down", "unknown"})
_STATE_VALUES = frozenset({"managed", "suspended", "retired"})
_BACKED_UP_VALUES = frozenset({"backed_up", "backed-up", "backedup"})
_NEVER_BACKED_UP_VALUES = frozenset({
    "never_backed_up", "never-backed-up", "neverbackedup",
    "no_backup", "no-backup", "nobackup",
})
_FAILING_VALUES = frozenset({"failing", "retrying", "backoff", "backoff_pending"})

_DATE_RE = re.compile(r"^(\d{4})[-/](\d{1,2})[-/](\d{1,2})$")
_INTERVAL_RE = re.compile(r"^(\d+)([hdwmy])$")
_INTERVAL_UNITS = {
    "h": timedelta(hours=1),
    "d": timedelta(days=1),
    "w": timedelta(weeks=1),
    "m": timedelta(days=30),
    "y": timedelta(days=365),
}
_MAX_INTERVAL = timedelta(days=36500)


# ---- AST ------------------------------------------------------------------- #

@dataclass(frozen=True)
class _And:
    children: tuple[_Node, ...]


@dataclass(frozen=True)
class _Or:
    children: tuple[_Node, ...]


@dataclass(frozen=True)
class _Not:
    child: _Node


@dataclass(frozen=True)
class _Text:
    value: str


@dataclass(frozen=True)
class _Field:
    field: str
    value: str


@dataclass(frozen=True)
class _Is:
    value: str


@dataclass(frozen=True)
class _Has:
    value: str


@dataclass(frozen=True)
class _Date:
    op: str
    value: str


@dataclass(frozen=True)
class _False:
    pass


_Node = _And | _Or | _Not | _Text | _Field | _Is | _Has | _Date | _False


# ---- tokenizer ------------------------------------------------------------- #

@dataclass(frozen=True)
class _Atom:
    # (text, was_quoted) segments allow ``site:"North DC"`` to stay one atom
    # while plain ``"core switch"`` is recognised as a quoted phrase.
    segments: tuple[tuple[str, bool], ...]

    @property
    def text(self) -> str:
        return "".join(text for text, _ in self.segments)

    @property
    def is_phrase(self) -> bool:
        return len(self.segments) == 1 and self.segments[0][1]


_Tok = str | _Atom  # "(", ")", "OR", "NOT" or an _Atom


def _add_warning(warnings: list[str], message: str) -> None:
    if message not in warnings:
        warnings.append(message)


def _short(value: str, limit: int = 32) -> str:
    clean = " ".join(value.split())
    return clean if len(clean) <= limit else clean[: limit - 1] + "…"


def _read_atom(
    text: str, start: int, warnings: list[str],
) -> tuple[tuple[tuple[str, bool], ...], int]:
    segments: list[tuple[str, bool]] = []
    buf: list[str] = []
    i, n = start, len(text)
    while i < n:
        ch = text[i]
        if ch.isspace() or ch in "()":
            break
        if ch == '"':
            if buf:
                segments.append(("".join(buf), False))
                buf = []
            i += 1
            quoted: list[str] = []
            closed = False
            while i < n:
                qch = text[i]
                if qch == "\\" and i + 1 < n:
                    quoted.append(text[i + 1])
                    i += 2
                    continue
                if qch == '"':
                    i += 1
                    closed = True
                    break
                quoted.append(qch)
                i += 1
            if not closed:
                _add_warning(warnings, "Unclosed quote — searched to the end of the box.")
            segments.append(("".join(quoted), True))
            continue
        buf.append(ch)
        i += 1
    if buf:
        segments.append(("".join(buf), False))
    if not segments:
        segments.append(("", False))
    return tuple(segments), i


def _tokenize(text: str, warnings: list[str]) -> list[_Tok]:
    tokens: list[_Tok] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "(":
            tokens.append("(")
            i += 1
            continue
        if ch == ")":
            tokens.append(")")
            i += 1
            continue
        if ch == "-":
            j = i + 1
            while j < n and text[j].isspace():
                j += 1
            if j < n and text[j] != ")":
                tokens.append("NOT")
                i = j
                continue
        segments, i = _read_atom(text, i, warnings)
        if len(segments) == 1 and not segments[0][1] and segments[0][0] == "OR":
            tokens.append("OR")
        else:
            tokens.append(_Atom(segments))
    return tokens


def _balance_parens(tokens: list[_Tok], warnings: list[str]) -> list[_Tok]:
    balanced: list[_Tok] = []
    depth = 0
    for tok in tokens:
        if tok == "(":
            depth += 1
            balanced.append(tok)
        elif tok == ")":
            if depth == 0:
                _add_warning(warnings, "Unmatched “)” ignored.")
            else:
                depth -= 1
                balanced.append(tok)
        else:
            balanced.append(tok)
    if depth:
        _add_warning(
            warnings,
            "Missing closing parenthesis — treated as closed at the end.",
        )
        balanced.extend([")"] * depth)
    return balanced


# ---- parser ---------------------------------------------------------------- #

class _Parser:
    def __init__(self, tokens: list[_Tok], warnings: list[str]) -> None:
        self.tokens = tokens
        self.warnings = warnings
        self.pos = 0

    def _peek(self) -> _Tok | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> _Tok | None:
        tok = self._peek()
        if tok is not None:
            self.pos += 1
        return tok

    def _warn(self, message: str) -> None:
        _add_warning(self.warnings, message)

    def parse(self) -> _Node | None:
        node = self._parse_or()
        while self.pos < len(self.tokens):
            tok = self._take()
            if tok == ")":
                self._warn("Unmatched “)” ignored.")
            elif tok == "OR":
                self._warn("Missing search term around “OR” — ignored.")
            elif tok == "NOT":
                self._warn("Nothing to exclude after “-” — ignored.")
            elif isinstance(tok, _Atom):
                self._warn("Could not read part of the search — ignored.")
        return node

    def _parse_or(self) -> _Node | None:
        parts: list[_Node] = []
        first = self._parse_and()
        if first is not None:
            parts.append(first)
        while self._peek() == "OR":
            self._take()
            nxt = self._parse_and()
            if nxt is None:
                self._warn("Missing search term after “OR” — ignored.")
                continue
            if not parts:
                self._warn("“OR” needs a term before it — ignored.")
            parts.append(nxt)
        if not parts:
            return None
        return parts[0] if len(parts) == 1 else _Or(tuple(parts))

    def _parse_and(self) -> _Node | None:
        parts: list[_Node] = []
        while True:
            tok = self._peek()
            if tok is None or tok == ")" or tok == "OR":
                break
            node = self._parse_unary()
            if node is not None:
                parts.append(node)
        if not parts:
            return None
        return parts[0] if len(parts) == 1 else _And(tuple(parts))

    def _parse_unary(self) -> _Node | None:
        tok = self._peek()
        if tok == "NOT":
            self._take()
            child = self._parse_unary()
            if child is None:
                self._warn("Nothing to exclude after “-” — ignored.")
                return None
            return _Not(child)
        if tok == "(":
            self._take()
            inner = self._parse_or()
            if self._peek() == ")":
                self._take()
            if inner is None:
                self._warn("Empty parentheses ignored.")
                return None
            return inner
        if isinstance(tok, _Atom):
            self._take()
            return self._atom(tok)
        return None

    def _atom(self, atom: _Atom) -> _Node | None:
        text = atom.text
        if not text:
            self._warn("Empty phrase ignored.")
            return None
        if atom.is_phrase:
            return _Text(text)
        first_text, first_quoted = atom.segments[0]
        if not first_quoted and ":" in first_text:
            prefix, rest = first_text.split(":", 1)
            key = prefix.strip().lower()
            value = rest + "".join(text for text, _ in atom.segments[1:])
            if key in _RESERVED_PREFIXES:
                if not value:
                    self._warn(f"Missing value after “{key}:” — matches no devices.")
                    return _False()
                if key in FIELD_ALIASES:
                    return _Field(FIELD_ALIASES[key], value)
                if key == "is":
                    return _Is(value)
                if key == "has":
                    return _Has(value)
                if key in _DATE_OPERATORS:
                    return _Date(key, value)
        # Unknown keyword:value (or plain word) is literal text, like Gmail.
        return _Text(text)


# ---- SQLAlchemy translation ------------------------------------------------ #

@dataclass(frozen=True)
class DeviceSearch:
    """Compiled device search: optional SQL clause plus user-facing notes."""

    clause: ColumnElement[bool] | None
    warnings: tuple[str, ...] = field(default_factory=tuple)


def _like_pattern(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _contains(column: Any, value: str) -> Any:
    return column.ilike(_like_pattern(value), escape="\\")


def _text_clause(value: str) -> Any:
    return or_(*(_contains(column, value) for column in TEXT_FIELDS.values()))


def _present(column: Any) -> Any:
    return and_(column.isnot(None), column != "")


def _parse_local_midnight(value: str) -> datetime | None:
    match = _DATE_RE.fullmatch(value.strip())
    if not match:
        return None
    year, month, day = (int(part) for part in match.groups())
    try:
        local_day = date(year, month, day)
    except ValueError:
        return None
    offset = _timezone_offset().utcoffset(None) or timedelta(0)
    midnight = datetime(local_day.year, local_day.month, local_day.day)
    try:
        return midnight - offset
    except OverflowError:
        # 0001-01-01 in a positive-offset zone (or 9999-12-31 in a negative
        # one) falls outside Python's datetime range; clamp to the boundary.
        return datetime.min if offset > timedelta(0) else datetime.max


def _is_clause(value: str, warnings: list[str]) -> Any:
    v = value.strip().lower()
    if v in _STATUS_VALUES:
        return Device.status == v
    if v in _STATE_VALUES:
        return Device.state == v
    if v in _BACKED_UP_VALUES:
        return Device.last_backup.isnot(None)
    if v in _NEVER_BACKED_UP_VALUES:
        return Device.last_backup.is_(None)
    if v in _FAILING_VALUES:
        return Device.consecutive_failures > 0
    _add_warning(
        warnings,
        f"Unknown is: filter “{_short(value)}” matches no devices — "
        "try up, down, managed, backed_up, never_backed_up, or failing.",
    )
    return false()


def _has_clause(value: str, warnings: list[str]) -> Any:
    v = value.strip().lower()
    if v == "backup":
        return Device.last_backup.isnot(None)
    if v == "failures":
        return Device.consecutive_failures > 0
    column = _HAS_COLUMNS.get(v)
    if column is not None:
        return _present(column)
    _add_warning(
        warnings,
        f"Unknown has: filter “{_short(value)}” matches no devices — "
        "try backup, failures, serial, model, version, image, role, platform, site, or location.",
    )
    return false()


def _date_clause(op: str, value: str, now: datetime, warnings: list[str]) -> Any:
    if op in {"after", "before"}:
        midnight = _parse_local_midnight(value)
        if midnight is None:
            _add_warning(
                warnings,
                f"Invalid date in {op}: “{_short(value)}” matches no devices — "
                "use YYYY-MM-DD.",
            )
            return false()
        if op == "after":
            return Device.last_backup >= midnight
        return Device.last_backup < midnight
    match = _INTERVAL_RE.fullmatch(value.strip().lower())
    delta: timedelta | None = None
    if match:
        amount = int(match.group(1))
        unit = _INTERVAL_UNITS.get(match.group(2))
        # Guard the multiplication: a 500-digit amount would raise
        # OverflowError building a timedelta even though it is way past the cap.
        if unit is not None and 0 < amount <= 1_000_000:
            candidate = unit * amount
            if candidate <= _MAX_INTERVAL:
                delta = candidate
    if delta is None:
        _add_warning(
            warnings,
            f"Invalid interval in {op}: “{_short(value)}” matches no devices — "
            "use e.g. 7d, 2w, 6m, 1y.",
        )
        return false()
    try:
        cutoff = now - delta
    except OverflowError:
        cutoff = datetime.min
    if op == "newer_than":
        return Device.last_backup > cutoff
    return Device.last_backup < cutoff


def _build(node: _Node, now: datetime, warnings: list[str]) -> Any:
    if isinstance(node, _And):
        return and_(*(_build(child, now, warnings) for child in node.children))
    if isinstance(node, _Or):
        return or_(*(_build(child, now, warnings) for child in node.children))
    if isinstance(node, _Not):
        # NULL predicates (missing model/site/last_backup, etc.) count as
        # "not matching", so excluding e.g. ``-site:lab`` keeps devices that
        # have no site yet instead of silently dropping them via SQL NULL.
        child = func.coalesce(_build(node.child, now, warnings), false())
        return not_(child)
    if isinstance(node, _Text):
        return _text_clause(node.value)
    if isinstance(node, _Field):
        return _contains(TEXT_FIELDS[node.field], node.value)
    if isinstance(node, _Is):
        return _is_clause(node.value, warnings)
    if isinstance(node, _Has):
        return _has_clause(node.value, warnings)
    if isinstance(node, _Date):
        return _date_clause(node.op, node.value, now, warnings)
    return false()


def build_device_search(raw_query: str, *, now: datetime | None = None) -> DeviceSearch:
    """Parse a Gmail-style query into a SQLAlchemy filter for ``Device``."""
    warnings: list[str] = []
    text = (raw_query or "").strip()
    if not text:
        return DeviceSearch(None)
    if len(text) > MAX_QUERY_LENGTH:
        text = text[:MAX_QUERY_LENGTH]
        _add_warning(
            warnings,
            f"Search is limited to {MAX_QUERY_LENGTH} characters; extra text was ignored.",
        )
    tokens = _tokenize(text, warnings)
    if len(tokens) > MAX_TOKENS:
        tokens = tokens[:MAX_TOKENS]
        _add_warning(warnings, "Search is too complex; extra terms were ignored.")
    tokens = _balance_parens(tokens, warnings)
    node = _Parser(tokens, warnings).parse()
    clause = None if node is None else _build(node, now or utcnow(), warnings)
    return DeviceSearch(clause, tuple(warnings))
