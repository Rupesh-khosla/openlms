"""Gmail-style device search language: parsing, SQL translation, edge cases."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from openlms.db import Device, SessionLocal
from openlms.services import device_search
from openlms.services.device_search import (
    MAX_QUERY_LENGTH,
    build_device_search,
)

PREFIX = "gsq-"
NOW = datetime(2026, 12, 24, 12, 0)
IST = timezone(timedelta(hours=5, minutes=30))


@pytest.fixture()
def gs_devices(seeded):
    rows = [
        Device(
            name="gsq-core", mgmt_ip="203.0.113.11", platform="ios",
            model="GSQ2960X-24TS", serial="GSQ-SER-001",
            os_version="15.2(7)E3", os_image="gsq-c2960x-universalk9.bin",
            role="core", site="North DC", location="Rack A",
            state="managed", status="up", source="manual", driver="telnet",
            # 19:00 UTC = 00:30 next day in UTC+05:30.
            last_backup=datetime(2026, 11, 30, 19, 0), consecutive_failures=0,
        ),
        Device(
            name="gsq-edge", mgmt_ip="203.0.113.12", platform="ios-xe",
            model="GSQ9200L-24T", serial=None,
            os_version="17.3.4", os_image=None,
            role="edge", site="South DC", location="Rack B",
            state="suspended", status="down", source="range_scan", driver="ssh",
            last_backup=None, consecutive_failures=3,
        ),
        Device(
            name="gsq-dist", mgmt_ip="203.0.113.13", platform="ios",
            model="GSQ2960X-48", serial="GSQ-SER-003",
            os_version="15.2(7)E3", os_image="gsq-c2960x-universalk9.bin",
            role="distribution", site="North DC", location="Rack C",
            state="retired", status="unknown", source="manual", driver="telnet",
            last_backup=datetime(2026, 12, 20, 12, 0), consecutive_failures=0,
        ),
        Device(
            name="gsq-fw", mgmt_ip="203.0.113.14", platform="asa",
            model=None, serial="GSQ-SER-004",
            os_version=None, os_image=None,
            role="firewall", site="Lab", location=None,
            state="managed", status="up", source="manual", driver="telnet",
            # Exactly the newer_than:7d / older_than:7d cutoff for NOW.
            last_backup=datetime(2026, 12, 17, 12, 0), consecutive_failures=1,
        ),
        Device(
            name="gsq-weird-%_", mgmt_ip="203.0.113.15", platform="ios",
            model="GSQ1000", serial=None, os_version="15.0", os_image=None,
            role=None, site="West DC", location="legacy:rack",
            state="managed", status="up", source="manual", driver="telnet",
            last_backup=None, consecutive_failures=0,
        ),
    ]
    with SessionLocal() as session:
        session.add_all(rows)
        session.commit()
    yield rows
    with SessionLocal() as session:
        session.query(Device).filter(
            Device.name.like(f"{PREFIX}%")
        ).delete(synchronize_session=False)
        session.commit()


@pytest.fixture()
def ist(monkeypatch):
    monkeypatch.setattr(device_search, "_timezone_offset", lambda: IST)


def _search(query: str, *, now: datetime = NOW):
    """Run a query over the gs_* fixture rows, returning (names, warnings)."""
    search = build_device_search(query, now=now)
    with SessionLocal() as session:
        db_query = session.query(Device).filter(Device.name.like(f"{PREFIX}%"))
        if search.clause is not None:
            db_query = db_query.filter(search.clause)
        names = {device.name for device in db_query.all()}
    return names, search.warnings


# --------------------------------------------------------------------------- #
# empty + literal + field structure
# --------------------------------------------------------------------------- #

def test_empty_query_means_no_filter():
    for raw in ("", "   ", "\t\n"):
        search = build_device_search(raw)
        assert search.clause is None
        assert search.warnings == ()


def test_bare_terms_are_implicit_and_case_insensitive(gs_devices, ist):
    assert _search("CORE")[0] == {"gsq-core"}
    # Bare terms search every searchable text field, not just the name.
    assert _search("gsq9200l")[0] == {"gsq-edge"}
    assert _search("gsq-")[0] == {row.name for row in gs_devices}
    assert _search("core rack")[0] == {"gsq-core"}
    assert _search("rack north")[0] == {"gsq-core", "gsq-dist"}
    assert _search("rack nope")[0] == set()


def test_quoted_phrases_need_the_exact_spacing(gs_devices, ist):
    assert _search('"North DC"')[0] == {"gsq-core", "gsq-dist"}
    assert _search('"Rack A"')[0] == {"gsq-core"}
    assert _search('"rack a"')[0] == {"gsq-core"}
    assert _search('"North"')[0] == {"gsq-core", "gsq-dist"}
    assert _search('"DC North"')[0] == set()
    names, warnings = _search('"core switch"')
    assert names == set()
    assert warnings == ()


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("name:gsq-edge", {"gsq-edge"}),
        ("hostname:gsq-dist", {"gsq-dist"}),
        ("device:gsq-fw", {"gsq-fw"}),
        ("ip:203.0.113.14", {"gsq-fw"}),
        ("mgmt_ip:203.0.113.13", {"gsq-dist"}),
        ("mgmtip:203.0.113.12", {"gsq-edge"}),
        ("address:203.0.113.11", {"gsq-core"}),
        ("model:GSQ9200L", {"gsq-edge"}),
        ("serial:GSQ-SER-001", {"gsq-core"}),
        ("sn:gsq-ser-004", {"gsq-fw"}),
        ("version:17.3", {"gsq-edge"}),
        ("os:17.3", {"gsq-edge"}),
        ("os_version:17.3", {"gsq-edge"}),
        ("ios:17.3", {"gsq-edge"}),
        ("image:c2960x", {"gsq-core", "gsq-dist"}),
        ("os_image:c2960x", {"gsq-core", "gsq-dist"}),
        ("platform:ios-xe", {"gsq-edge"}),
        ("role:core", {"gsq-core"}),
        ("tier:firewall", {"gsq-fw"}),
        ('site:"South DC"', {"gsq-edge"}),
        ('location:"Rack A"', {"gsq-core"}),
        ("state:retired", {"gsq-dist"}),
        ("status:down", {"gsq-edge"}),
        ("source:range_scan", {"gsq-edge"}),
        ("driver:ssh", {"gsq-edge"}),
        # Multiple field filters are ANDed; quoted values may hold spaces.
        ('model:GSQ2960X site:"North DC" role:distribution', {"gsq-dist"}),
        # Field names are case-insensitive too.
        ("MODEL:gsq1000", {"gsq-weird-%_"}),
    ],
)
def test_field_filters_and_aliases(gs_devices, ist, query, expected):
    names, warnings = _search(query)
    assert names == expected
    assert warnings == ()


def test_unknown_prefix_is_literal_text_like_gmail(gs_devices, ist):
    # "legacy" is not a search field, so the whole token is plain text.
    names, warnings = _search("legacy:rack")
    assert names == {"gsq-weird-%_"}
    assert warnings == ()
    assert _search("bogus:value")[0] == set()
    assert _search("bogus:value")[1] == ()


def test_recognised_field_without_value_warns_and_matches_nothing(gs_devices, ist):
    for query, key in (
        ("name:", "name"), ("site:", "site"), ("status:", "status"),
        ("is:", "is"), ("has:", "has"), ("after:", "after"),
        ("newer_than:", "newer_than"), ('site:""', "site"),
    ):
        names, warnings = _search(query)
        assert names == set(), query
        assert any(f"Missing value after “{key}:”" in w for w in warnings), (
            query, warnings,
        )


def test_like_wildcards_are_literal(gs_devices, ist):
    assert _search("%")[0] == {"gsq-weird-%_"}
    # "_" is literal: it matches the device name and the "range_scan" source.
    assert _search("_")[0] == {"gsq-edge", "gsq-weird-%_"}
    assert _search('"%"')[0] == {"gsq-weird-%_"}
    assert _search('"_"')[0] == {"gsq-edge", "gsq-weird-%_"}
    assert _search("name:%")[0] == {"gsq-weird-%_"}
    assert _search("name:_")[0] == {"gsq-weird-%_"}
    assert _search("source:range_scan")[0] == {"gsq-edge"}
    # If "_" leaked through as a SQL wildcard this would match GSQ9200L.
    assert _search("model:GSQ_200L")[0] == set()
    assert _search("model:%")[0] == set()
    assert _search("name:gsq\\")[0] == set()


# --------------------------------------------------------------------------- #
# negation, OR, grouping
# --------------------------------------------------------------------------- #

def test_negation_excludes_terms_fields_phrases_and_groups(gs_devices, ist):
    assert _search("-site:Lab")[0] == {
        "gsq-core", "gsq-edge", "gsq-dist", "gsq-weird-%_",
    }
    assert _search('-site:"North DC"')[0] == {
        "gsq-edge", "gsq-fw", "gsq-weird-%_",
    }
    assert _search('-"North DC"')[0] == {
        "gsq-edge", "gsq-fw", "gsq-weird-%_",
    }
    assert _search("-status:up")[0] == {"gsq-edge", "gsq-dist"}
    assert _search('-(site:Lab OR site:"North DC")')[0] == {
        "gsq-edge", "gsq-weird-%_",
    }
    assert _search("gsq- -status:down")[0] == {
        "gsq-core", "gsq-dist", "gsq-fw", "gsq-weird-%_",
    }
    # Missing columns count as "does not match", so exclusion keeps them.
    assert _search("-model:gsq")[0] == {"gsq-fw"}
    assert _search("-has:serial")[0] == {"gsq-edge", "gsq-weird-%_"}
    # Double negation cancels out.
    assert _search("--status:down")[0] == {"gsq-edge"}
    names, warnings = _search("gsq- -model:gsq")
    assert names == {"gsq-fw"}
    assert warnings == ()


def test_or_and_parentheses(gs_devices, ist):
    assert _search('site:"South DC" OR role:firewall')[0] == {"gsq-edge", "gsq-fw"}
    assert _search('(site:"North DC" OR role:firewall) status:up')[0] == {
        "gsq-core", "gsq-fw",
    }
    assert _search("((role:edge))")[0] == {"gsq-edge"}
    # Implicit AND binds tighter than OR, so this is role:edge OR
    # (role:firewall AND site:"South DC") -- the firewall is in "Lab".
    assert _search('role:edge OR role:firewall site:"South DC"')[0] == {"gsq-edge"}
    assert _search('role:firewall OR role:edge site:"South DC"')[0] == {
        "gsq-edge", "gsq-fw",
    }
    # Implicit AND binds tighter than OR:
    # status:up OR (role:firewall AND status:down) == status:up here.
    assert _search("status:up OR role:firewall status:down")[0] == {
        "gsq-core", "gsq-fw", "gsq-weird-%_",
    }
    # OR must be uppercase; lowercase "or" is an ordinary search term. The
    # edge row matches role:edge but contains no "or" in any field.
    names, warnings = _search("role:edge or")
    assert names == set()
    assert warnings == ()
    # Quoted "OR" is literal text ("North" contains "or"), not the operator.
    assert _search('"OR"')[0] == {"gsq-core", "gsq-dist"}
    # Lowercase "or" is literal text just like any other word ("core" and
    # "North" both contain "or", so a plain term for it still matches).
    assert _search("role:core or")[0] == {"gsq-core"}


def test_nested_groups_and_negated_groups(gs_devices, ist):
    # There is no explicit AND keyword (like Gmail, AND is implicit); a
    # literal "AND" is just a search term.
    query = '((site:"North DC" OR site:"South DC") -status:unknown) ' \
            "OR role:firewall"
    assert _search(query)[0] == {"gsq-core", "gsq-edge", "gsq-fw"}
    names, warnings = _search("status:up AND role:firewall")
    assert names == set()
    assert warnings == ()
    assert _search('-(status:down OR state:retired) site:"North DC"')[0] == {
        "gsq-core",
    }
    deep = "(" * 50 + "name:gsq-core" + ")" * 50
    names, warnings = _search(deep)
    assert names == {"gsq-core"}
    assert warnings == ()
    many_not = "-" * 50 + "name:gsq-edge"
    names, warnings = _search(many_not)
    assert names == {"gsq-edge"}
    assert warnings == ()


# --------------------------------------------------------------------------- #
# is: / has:
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("is:up", {"gsq-core", "gsq-fw", "gsq-weird-%_"}),
        ('is:"Up"', {"gsq-core", "gsq-fw", "gsq-weird-%_"}),
        ("is:down", {"gsq-edge"}),
        ("is:unknown", {"gsq-dist"}),
        ("is:managed", {"gsq-core", "gsq-fw", "gsq-weird-%_"}),
        ("is:suspended", {"gsq-edge"}),
        ("is:retired", {"gsq-dist"}),
        ("is:backed_up", {"gsq-core", "gsq-dist", "gsq-fw"}),
        ("is:backed-up", {"gsq-core", "gsq-dist", "gsq-fw"}),
        ("is:never_backed_up", {"gsq-edge", "gsq-weird-%_"}),
        ("is:no_backup", {"gsq-edge", "gsq-weird-%_"}),
        ("is:failing", {"gsq-edge", "gsq-fw"}),
        ("is:retrying", {"gsq-edge", "gsq-fw"}),
        ("-is:down", {"gsq-core", "gsq-dist", "gsq-fw", "gsq-weird-%_"}),
    ],
)
def test_is_filters(gs_devices, ist, query, expected):
    names, warnings = _search(query)
    assert names == expected
    assert warnings == ()


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("has:backup", {"gsq-core", "gsq-dist", "gsq-fw"}),
        ("has:failures", {"gsq-edge", "gsq-fw"}),
        ("has:serial", {"gsq-core", "gsq-dist", "gsq-fw"}),
        ("has:model", {"gsq-core", "gsq-edge", "gsq-dist", "gsq-weird-%_"}),
        ("has:version", {"gsq-core", "gsq-edge", "gsq-dist", "gsq-weird-%_"}),
        ("has:os", {"gsq-core", "gsq-edge", "gsq-dist", "gsq-weird-%_"}),
        ("has:image", {"gsq-core", "gsq-dist"}),
        ("has:role", {"gsq-core", "gsq-edge", "gsq-dist", "gsq-fw"}),
        ("has:platform", {"gsq-core", "gsq-edge", "gsq-dist", "gsq-fw", "gsq-weird-%_"}),
        ("has:site", {"gsq-core", "gsq-edge", "gsq-dist", "gsq-fw", "gsq-weird-%_"}),
        ("has:location", {"gsq-core", "gsq-edge", "gsq-dist", "gsq-weird-%_"}),
        ("-has:model", {"gsq-fw"}),
        ("has:backup -has:failures", {"gsq-core", "gsq-dist"}),
    ],
)
def test_has_filters(gs_devices, ist, query, expected):
    names, warnings = _search(query)
    assert names == expected
    assert warnings == ()


def test_unknown_is_and_has_values_match_nothing_with_warning(gs_devices, ist):
    names, warnings = _search("is:bogus")
    assert names == set()
    assert any("Unknown is: filter" in w and "bogus" in w for w in warnings)

    names, warnings = _search("has:nope")
    assert names == set()
    assert any("Unknown has: filter" in w and "nope" in w for w in warnings)

    # Even under negation the warning is surfaced and the result is known.
    names, warnings = _search("-is:bogus")
    assert names == {row.name for row in gs_devices}
    assert any("Unknown is: filter" in w for w in warnings)


# --------------------------------------------------------------------------- #
# backup dates (last_backup)
# --------------------------------------------------------------------------- #

def test_after_before_use_the_configured_timezone(gs_devices, ist):
    # Local midnight 2026-12-01 in UTC+05:30 is 2026-11-30 18:30 UTC.
    assert _search("after:2026-12-01")[0] == {"gsq-core", "gsq-dist", "gsq-fw"}
    assert _search("before:2026-12-01")[0] == set()
    assert _search("before:2026-12-17")[0] == {"gsq-core"}
    assert _search("after:2026/12/20")[0] == {"gsq-dist"}
    assert _search('after:"2026-12-01"')[0] == {"gsq-core", "gsq-dist", "gsq-fw"}
    # Date values are strict comparisons: boundary is never equal in UTC,
    # but check the timestamp is clamped properly with odd dates too.


def test_after_before_follow_timezone_changes(gs_devices, monkeypatch):
    monkeypatch.setattr(device_search, "_timezone_offset", lambda: UTC)
    # In UTC the core backup at 2026-11-30 19:00 is before Dec 1.
    assert _search("after:2026-12-01")[0] == {"gsq-dist", "gsq-fw"}
    assert _search("before:2026-12-01")[0] == {"gsq-core"}

    monkeypatch.setattr(device_search, "_timezone_offset", lambda: IST)
    assert _search("before:2026-12-01")[0] == set()


def test_relative_backup_windows(gs_devices, ist):
    # now = 2026-12-24 12:00 UTC
    assert _search("newer_than:7d")[0] == {"gsq-dist"}
    assert _search("older_than:7d")[0] == {"gsq-core"}
    assert _search("newer_than:1m")[0] == {"gsq-core", "gsq-dist", "gsq-fw"}
    assert _search("older_than:30d")[0] == set()
    assert _search("newer_than:12h")[0] == set()
    assert _search("older_than:1h")[0] == {"gsq-core", "gsq-dist", "gsq-fw"}
    assert _search("newer_than:1y")[0] == {"gsq-core", "gsq-dist", "gsq-fw"}
    assert _search("newer_than:2w")[0] == {"gsq-dist", "gsq-fw"}
    # Strict boundary: the firewall backup is exactly 7 days old.
    assert "gsq-fw" not in _search("newer_than:7d")[0]
    assert "gsq-fw" not in _search("older_than:7d")[0]
    # An unbacked device is neither newer nor older; it needs is:never_backed_up.
    assert "gsq-edge" not in _search("older_than:1y")[0]
    assert _search("is:never_backed_up")[0] == {"gsq-edge", "gsq-weird-%_"}


def test_date_operators_can_be_combined_with_other_terms(gs_devices, ist):
    assert _search('newer_than:7d site:"North DC"')[0] == {"gsq-dist"}
    # core's UTC backup on Nov 30 19:00 is Dec 1 00:30 in UTC+05:30, so it
    # counts as after:2026-12-01; only the firewall has failures.
    assert _search("after:2026-12-01 -has:failures")[0] == {
        "gsq-core", "gsq-dist",
    }
    assert _search("after:2026-12-01 OR older_than:7d")[0] == {
        "gsq-core", "gsq-dist", "gsq-fw",
    }
    assert _search("-(after:2026-12-01) is:backed_up")[0] == set()


def test_invalid_dates_and_intervals_warn_and_match_nothing(gs_devices, ist):
    invalid = [
        ("after:2026-13-01", "Invalid date in after"),
        ("before:2026-02-30", "Invalid date in before"),
        ("after:soon", "Invalid date in after"),
        ("before:12/31/2026", "Invalid date in before"),
        ("after:2026-12", "Invalid date in after"),
        ("newer_than:7", "Invalid interval in newer_than"),
        ("newer_than:0d", "Invalid interval in newer_than"),
        ("older_than:-1d", "Invalid date in older_than" if False else "Invalid interval in older_than"),
        ("newer_than:5q", "Invalid interval in newer_than"),
        ("newer_than:999999y", "Invalid interval in newer_than"),
        ("older_than:" + "9" * 400 + "d", "Invalid interval in older_than"),
    ]
    for query, fragment in invalid:
        if query == "older_than:-1d":
            # "-1d" is lexed as an interval candidate with a stray minus; it
            # does not match the interval grammar.
            fragment = "Invalid interval in older_than"
        names, warnings = _search(query, now=NOW)
        assert names == set(), query
        assert any(fragment in w for w in warnings), (query, warnings)


def test_extreme_dates_do_not_crash(gs_devices, ist):
    # 0001-01-01 (UTC+05:30) and 9999-12-31 fall outside datetime range after
    # conversion; they clamp to the boundary instead of raising.
    names, warnings = _search("after:0001-01-01")
    assert warnings == ()
    assert names == {"gsq-core", "gsq-dist", "gsq-fw"}
    names, warnings = _search("before:9999-12-31")
    assert warnings == ()
    assert names == {"gsq-core", "gsq-dist", "gsq-fw"}
    assert _search("after:9999-12-31")[0] == set()
    assert _search("before:0001-01-01")[0] == set()


# --------------------------------------------------------------------------- #
# lenient syntax handling
# --------------------------------------------------------------------------- #

def test_unclosed_quote_searches_to_end_with_warning(gs_devices, ist):
    names, warnings = _search('"gsq-core')
    assert names == {"gsq-core"}
    assert any("Unclosed quote" in w for w in warnings)
    names, warnings = _search('site:"North DC')
    assert names == {"gsq-core", "gsq-dist"}
    assert any("Unclosed quote" in w for w in warnings)
    # Escaped quotes inside a phrase keep the phrase closed.
    names, warnings = _search('name:"gsq\\"core"')
    assert names == set()
    assert warnings == ()


def test_balance_and_syntax_warnings_do_not_raise(gs_devices, ist):
    cases = [
        ("(gsq-core", "Missing closing parenthesis", {"gsq-core"}),
        ("((gsq-core", "Missing closing parenthesis", {"gsq-core"}),
        ("gsq-core)", "Unmatched “)” ignored.", {"gsq-core"}),
        ("()", "Empty parentheses ignored.", {row.name for row in gs_devices}),
        ("(", "Missing closing parenthesis", {row.name for row in gs_devices}),
        (")", "Unmatched “)” ignored.", {row.name for row in gs_devices}),
        ('""', "Empty phrase ignored.", {row.name for row in gs_devices}),
        # A trailing "-" with nothing after it is an ordinary hyphen.
        ("-", None, {row.name for row in gs_devices}),
        ("site:Lab -", None, {"gsq-fw"}),
        ("site:Lab OR", "Missing search term after “OR”", {"gsq-fw"}),
        ("OR site:Lab", "“OR” needs a term before it", {"gsq-fw"}),
        ("OR", "Missing search term after “OR”", {row.name for row in gs_devices}),
        ("-()", "Empty parentheses ignored.", {row.name for row in gs_devices}),
    ]
    for query, fragment, expected in cases:
        names, warnings = _search(query)
        assert names == expected, query
        if fragment is None:
            assert warnings == (), (query, warnings)
        else:
            assert any(fragment in w for w in warnings), (query, warnings)


def test_valid_group_negation_near_operator_tokens(gs_devices, ist):
    names, warnings = _search("site:Lab -()-")
    assert warnings
    names, warnings = _search("site:Lab -(status:down)")
    assert names == {"gsq-fw"}
    assert warnings == ()
    names, warnings = _search("site:Lab -(-status:down)")
    assert names == set()
    assert warnings == ()


def test_query_length_and_complexity_caps(gs_devices, ist):
    long_query = "gsq-core " * 100
    names, warnings = _search(long_query)
    assert names == {"gsq-core"}
    assert any(str(MAX_QUERY_LENGTH) in w for w in warnings)

    flood = "gsq " * 130
    names, warnings = _search(flood)
    assert names == {row.name for row in gs_devices}
    assert any("Search is too complex" in w for w in warnings)
    assert any(str(MAX_QUERY_LENGTH) in w for w in warnings)

    deep = "(" * 200 + "name:gsq-core" + ")" * 200
    names, warnings = _search(deep)
    assert warnings
    assert isinstance(names, set)


def test_hostile_inputs_never_raise_or_inject_sql(gs_devices, ist):
    hostile = [
        "name:gsq'OR'1'='1",
        "name:gsq' OR '1'='1",
        "' OR 1=1 --",
        '" OR ""=""',
        "name:\"; DROP TABLE devices; --",
        "%_%_%",
        "\\\\",
        "name:\\\\",
        '"\\\\"',
        "site:Lab\x00x",
        "\x00",
        "((()))",
        "((((((((((((((((((((((((((((((((((((((",
        ")))))))))))))))))))))))))))))))))))))",
        "name:(((",
        ")(site:Lab",
        "a:b:c",
        "::",
        "site:::",
        "after:9999-99-99",
        "before:0000-00-00",
        "newer_than:0h",
        "older_than:" + "9" * 500 + "y",
        "newer_than:7d newer_than:7d",
        '"unclosed \\"',
        "- - - -",
        "not:operator",
        "IS:UP",
        "is:UP",
        "has:BACKUP",
        "OR OR OR",
        "()OR()",
        "（）",
        "gsq-💥",
        "\r\n\t",
        "site:Lab OR (model:GSC1000 AND -status:down)",
    ]
    for query in hostile:
        names, warnings = _search(query)
        assert isinstance(names, set), query
        assert isinstance(warnings, tuple), query
    # The classic tautology injection must match nothing, not everything.
    assert _search("name:gsq'OR'1'='1")[0] == set()
    assert _search("' OR 1=1 --")[0] == set()
    # Uppercase/normalised operator names still work.
    assert _search("IS:UP")[0] == {"gsq-core", "gsq-fw", "gsq-weird-%_"}
    assert _search("is:UP")[0] == _search("IS:UP")[0]
    assert _search("has:BACKUP")[0] == {"gsq-core", "gsq-dist", "gsq-fw"}


def test_compiled_sql_binds_every_user_value():
    from sqlalchemy.dialects import sqlite

    search = build_device_search("name:evil%_' OR 1=1")
    sql = str(search.clause.compile(
        dialect=sqlite.dialect(), compile_kwargs={"literal_binds": False},
    ))
    assert "evil" not in sql
    assert sql.upper().count("?") or ":name_" in sql
