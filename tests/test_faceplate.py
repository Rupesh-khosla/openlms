"""Faceplate grouping: stacks need one bank per member, not one giant uplink pile."""
from pathlib import Path
from types import SimpleNamespace

from openlms.webapp.routes_ui import _build_faceplate, _speed_bucket


def _iface(name, mode="access", admin="up", oper="up", speed=None):
    return SimpleNamespace(name=name, mode=mode, admin_status=admin,
                           oper_status=oper, speed=speed)


def test_stack_members_get_their_own_faceplate_bank():
    interfaces = []
    for member in (1, 2):
        interfaces += [
            _iface(f"Gi{member}/0/{n}", mode="trunk" if n in (1, 2) else "access")
            for n in range(1, 25)
        ]
        interfaces += [_iface(f"Gi{member}/1/{n}") for n in range(1, 5)]
        interfaces += [_iface(f"Te{member}/1/{n}") for n in range(1, 3)]
    interfaces.append(_iface("Fa0", mode="routed", admin="down", oper="down"))
    interfaces.append(_iface("Po2"))

    banks = _build_faceplate(interfaces)

    assert len(banks) == 2
    first, second = banks
    assert first["label"] == "Member 1"
    assert len(first["access"]) == 24
    assert len(first["side"]) == 6
    assert [t["label"] for t in first["side"]] == [
        "Gi 1", "Gi 2", "Gi 3", "Gi 4", "Te 1", "Te 2",
    ]
    assert second["label"] == "Member 2"
    assert len(second["access"]) == 24
    assert len(second["side"]) == 6
    assert [t["label"] for t in second["side"]] == [
        "Gi 1", "Gi 2", "Gi 3", "Gi 4", "Te 1", "Te 2",
    ]
    # Fa0 is a rear-panel service port, so no front-panel MGMT jack.
    # Port-channel interfaces never get a physical jack.
    names = [t["port"].name for bank in banks
             for key in ("access", "side") for t in bank[key]]
    assert "Fa0" not in names
    assert "Po2" not in names


def test_stack_banks_keep_the_same_height_inputs():
    """Both members of a 24-port stack have identical plate/side counts."""
    interfaces = []
    for member in (1, 2):
        interfaces += [_iface(f"Gi{member}/0/{n}") for n in range(1, 25)]
        interfaces += [_iface(f"Gi{member}/1/{n}") for n in range(1, 5)]
        interfaces += [_iface(f"Te{member}/1/{n}") for n in range(1, 3)]
    interfaces.append(_iface("Fa0", mode="routed", admin="down", oper="down"))

    banks = _build_faceplate(interfaces)

    assert [(len(b["access"]), len(b["side"])) for b in banks] == [(24, 6), (24, 6)]


def test_single_switch_keeps_sfp_ports_on_the_side():
    interfaces = [_iface(f"Gi1/0/{n}") for n in range(1, 27)]
    interfaces[24].mode = "trunk"  # Gi1/0/25, like the verified 24-port faceplate
    interfaces.append(_iface("Fa0", mode="routed", admin="down", oper="down"))

    banks = _build_faceplate(interfaces)

    assert len(banks) == 1
    bank = banks[0]
    assert len(bank["access"]) == 24
    assert [t["label"] for t in bank["side"]] == ["25", "26"]
    assert all(t["cage"] for t in bank["side"])


def test_copper_trunk_port_stays_on_the_copper_plate():
    """A copper uplink at Gi1/0/24 must not become an SFP cage (device 18)."""
    interfaces = [_iface(f"Gi1/0/{n}") for n in range(1, 27)]
    interfaces[23].mode = "trunk"  # Gi1/0/24, trunk on copper port 24
    interfaces.append(_iface("Fa0", mode="routed", admin="down", oper="down"))

    bank = _build_faceplate(interfaces, model="C2960S-24TD-L")[0]

    assert len(bank["access"]) == 24
    assert [t["label"] for t in bank["access"]] == [str(n) for n in range(1, 25)]
    assert bank["access_ports"][23].mode == "trunk"
    assert [t["label"] for t in bank["side"]] == ["25", "26"]
    assert all(t["cage"] for t in bank["side"])


def test_24_port_model_keeps_all_copper_ports_with_many_trunks():
    interfaces = [_iface(f"Gi1/0/{n}") for n in range(1, 25)]
    for n in range(13, 21):
        interfaces[n - 1].mode = "trunk"
    interfaces += [_iface(f"Te1/1/{n}") for n in range(1, 5)]

    bank = _build_faceplate(interfaces, model="C9200L-24T-4X")[0]

    assert len(bank["access"]) == 24
    assert [t["label"] for t in bank["access"]] == [str(n) for n in range(1, 25)]
    assert len(bank["side"]) == 4
    assert [t["port"].name for t in bank["side"]] == [
        f"Te1/1/{n}" for n in range(1, 5)
    ]
    assert [t["label"] for t in bank["side"]] == ["Te 1", "Te 2", "Te 3", "Te 4"]
    assert all(t["cage"] for t in bank["side"])


def test_four_sfp_model_puts_ports_25_to_28_on_the_side():
    interfaces = [_iface(f"Gi1/0/{n}") for n in range(1, 29)]
    interfaces[27].mode = "trunk"

    bank = _build_faceplate(interfaces, model="C2960S-24TS-L")[0]

    assert len(bank["access"]) == 24
    assert [t["label"] for t in bank["side"]] == ["25", "26", "27", "28"]
    assert all(t["cage"] for t in bank["side"])


def test_fiber_only_model_has_no_copper_plate():
    interfaces = [_iface(f"Te1/{n}") for n in range(1, 33)]

    bank = _build_faceplate(interfaces, model="C4500X-32")[0]

    assert bank["access"] == []
    assert len(bank["side"]) == 32
    assert all(t["cage"] for t in bank["side"])


def test_stacked_model_keeps_copper_and_module_groups():
    interfaces = []
    for member in (1, 2):
        interfaces += [
            _iface(f"Gi{member}/0/{n}", mode="trunk" if n in (1, 2) else "access")
            for n in range(1, 25)
        ]
        interfaces += [_iface(f"Gi{member}/1/{n}") for n in range(1, 5)]
        interfaces += [_iface(f"Te{member}/1/{n}") for n in range(1, 3)]

    banks = _build_faceplate(interfaces, model="C3750X-24")

    assert [(len(b["access"]), len(b["side"])) for b in banks] == [(24, 6), (24, 6)]
    assert [t["label"] for t in banks[0]["side"]] == [
        "Gi 1", "Gi 2", "Gi 3", "Gi 4", "Te 1", "Te 2",
    ]


def test_management_only_bank_uses_wide_uplinks_not_access():
    banks = _build_faceplate([_iface("Fa0", mode="routed", admin="down", oper="down")])

    assert len(banks) == 1
    assert banks[0]["access"] == []
    assert [t["label"] for t in banks[0]["side"]] == ["MGMT"]
    assert not banks[0]["side"][0]["cage"]


def test_no_ports_means_no_banks():
    assert _build_faceplate([]) == []


def test_speed_bucket_matches_cisco_led_colours():
    assert _speed_bucket("1000") == "1g"
    assert _speed_bucket("a-1000") == "1g"
    assert _speed_bucket("10000") == "1g"
    assert _speed_bucket("100") == "100m"
    assert _speed_bucket("a-100") == "100m"
    assert _speed_bucket("10") == "10m"
    assert _speed_bucket(None) == ""
    assert _speed_bucket("auto") == ""


def test_tiles_carry_the_speed_bucket_for_live_ports():
    interfaces = [
        _iface("Gi1/0/1", speed="1000"),
        _iface("Gi1/0/2", speed="100"),
        _iface("Gi1/0/3", speed="10"),
        _iface("Gi1/0/4"),
        _iface("Gi1/0/5", oper="down", admin="down"),
        _iface("Gi1/0/6", speed="1000"),
    ]
    interfaces[5].mode = "trunk"

    bank = _build_faceplate(interfaces)[0]
    buckets = {t["port"].name: t["speed"] for t in bank["access"]}
    assert buckets == {
        "Gi1/0/1": "1g", "Gi1/0/2": "100m", "Gi1/0/3": "10m",
        "Gi1/0/4": "", "Gi1/0/5": "",
    }
    assert bank["side"][0]["speed"] == "1g"


def test_sfp_cage_colour_does_not_override_link_state():
    """Admin-down and down SFP cages must show their state, not purple."""
    css = (Path(__file__).resolve().parent.parent / "openlms" / "webapp"
           / "static" / "openlms.css").read_text(encoding="utf-8")
    sfp = css.index(".port-sfp .jack-shell")
    for rule in (
        ".port-up .jack-shell",
        ".port-down .jack-shell",
        ".port-admin-down .jack-shell",
        ".speed-1g .jack-shell",
        ".speed-100m .jack-shell",
        ".speed-10m .jack-shell",
    ):
        assert sfp < css.index(rule), f"{rule} must win over .port-sfp"


def test_sfp_cage_markup_draws_duplex_lc_ports():
    """The SFP silhouette is a chamfered cage with twin LC ports and a bail bar."""
    root = Path(__file__).resolve().parent.parent / "openlms" / "webapp"
    template = (root / "templates" / "device_detail.html").read_text(encoding="utf-8")
    css = (root / "static" / "openlms.css").read_text(encoding="utf-8")
    assert template.count('class="jack-lc"') == 2
    assert 'class="jack-bail"' in template
    assert ".jack-lc" in css
    assert ".port-admin-down .jack-lc" in css
