"""Phase 4 tests: settings-driven Ollama brain + proof-digest prompt budget."""
from __future__ import annotations

import math

import pytest

from openlms.db import SessionLocal, Setting
from openlms.rca.llm import (
    DIGEST_MAX_CHARS,
    LLMClient,
    OllamaProvider,
    build_proof_digest,
    _resolve_ollama,
)


@pytest.fixture(autouse=True)
def _clean_settings():
    yield
    with SessionLocal() as session:
        session.query(Setting).filter(
            Setting.key.in_(("rca.ollama_model", "rca.ollama_url"))
        ).delete()
        session.commit()


# --------------------------------------------------------------------------- #
# settings-driven brain: DB override > env > provider default
# --------------------------------------------------------------------------- #
def test_resolve_prefers_db_override(database, monkeypatch):
    from openlms.services.settings import set_setting

    monkeypatch.setenv("OLLAMA_MODEL", "env-model:1b")
    set_setting("rca.ollama_model", "setting-model:7b")
    set_setting("rca.ollama_url", "http://ollama-host:11434")
    url, model = _resolve_ollama()
    assert model == "setting-model:7b"
    assert url == "http://ollama-host:11434"


def test_resolve_falls_back_to_env(database, monkeypatch):
    monkeypatch.setenv("OLLAMA_MODEL", "env-model:1b")
    monkeypatch.setenv("OLLAMA_URL", "http://127.0.0.1:11434")
    url, model = _resolve_ollama()
    assert model == "env-model:1b"
    assert url == "http://127.0.0.1:11434"


def test_resolve_none_when_unset(database, monkeypatch):
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)
    monkeypatch.delenv("OLLAMA_URL", raising=False)
    url, model = _resolve_ollama()
    assert url is None
    assert model is None


def test_provider_init_uses_setting_over_env(database, monkeypatch):
    from openlms.services.settings import set_setting

    monkeypatch.setenv("OLLAMA_MODEL", "env-model:1b")
    set_setting("rca.ollama_model", "setting-model:7b")
    monkeypatch.setattr(
        OllamaProvider, "is_available",
        property(lambda self: True),
    )
    client = LLMClient()
    client._init_providers()
    names = [p.name for p in client.providers]
    assert "Ollama(setting-model:7b)" in names
    assert not any("env-model" in n for n in names)

# --------------------------------------------------------------------------- #
# proof digest: ≤2k tokens, proof-first, deterministic budget
# --------------------------------------------------------------------------- #
def _fat_evidence() -> dict:
    """Worst-case realistic evidence dict (as produced by to_context_dict)."""
    return {
        "alert": {"id": 42, "kind": "interface_down", "device_id": 3,
                  "opened_at": "2026-10-06T12:00:00+00:00"},
        "device": {"name": "acc-sw-01", "platform": "cisco_ios",
                   "mgmt_ip": "10.10.0.10", "status": "polled"},
        "syslog": [
            {"mnemonic": "LINEPROTO-5-UPDOWN", "severity": 5,
             "message": f"Line protocol on Interface GigabitEthernet1/0/{i}, "
                        f"changed state to down",
             "received_at": "2026-10-06T11:59:00+00:00"}
            for i in range(15)
        ],
        "topology_events": [
            {"kind": "link_down", "summary": f"Gi1/0/{i} down",
             "occurred_at": "2026-10-06T11:58:00+00:00", "severity": "warning"}
            for i in range(12)
        ],
        "metrics_recent": [
            {"cpu": 97, "mem": 88, "ts": "2026-10-06T11:59:00+00:00"}
            for _ in range(10)
        ],
        "stp_history": [
            {"kind": "stp_root_change", "vlan": 10, "summary": "root changed"}
            for _ in range(10)
        ],
        "config_diff_preview": "interface GigabitEthernet1/0/24\n shutdown\n" * 40,
        "config_diff_stats": {"added": 12, "removed": 4, "changed_lines": 16},
        "config_certainty": "windowed",
        "related_alerts": [
            {"kind": "device_down", "severity": "critical", "message": "x" * 80}
            for _ in range(10)
        ],
        "job_runs": [{"kind": "poll", "status": "success"} for _ in range(5)],
        "mac_moves": [{"mac": "0050.56aa.0102", "vlan": 10} for _ in range(5)],
        "interface_flaps": [
            {"interface": f"Gi1/0/{i}", "flaps": 3, "window_min": 10}
            for i in range(5)
        ],
        "neighbors": [{"name": f"nbr-{i}", "port": "Gi0/1"} for i in range(8)],
        "peer_evidence": [
            {"neighbor_name": "dist-sw-01", "neighbor_port": "Gi0/2",
             "interface_state": "up"} for _ in range(5)
        ],
        "counter_spikes": [
            {"interface": "Gi1/0/24", "crc_delta": 4822, "util_in": 57.0}
            for _ in range(8)
        ],
        "reboot_suspected": True,
        "evidence_quality": 0.83,
        "notes": ["config_change_window_empty", "peer_device_not_in_inventory"] * 5,
    }


def test_proof_digest_under_2k_tokens():
    digest = build_proof_digest(
        {"id": 42, "kind": "interface_down", "severity": "critical",
         "message": "Gi1/0/24 down"},
        _fat_evidence(),
        {"root_cause": "physical_layer_down", "confidence": 0.62},
    )
    est_tokens = math.ceil(len(digest) / 4)
    assert len(digest) <= DIGEST_MAX_CHARS, f"digest {len(digest)} chars"
    assert est_tokens <= 2000, f"~{est_tokens} tokens"
    # proof material present
    assert digest.startswith("PROOF DIGEST")
    assert "candidate:" in digest
    assert "syslog:" in digest
    assert "counter_spikes:" in digest
    assert "config_certainty=windowed" in digest
    # large lists were capped, not dumped whole
    assert "(+9 more)" in digest  # 15 syslog rows → 6 shown


def test_proof_digest_hard_cap_on_pathological_input():
    # max-width rows in every section so the sum of per-section caps (~9k)
    # exceeds the global budget — truncation must engage
    ev = _fat_evidence()
    for key in ("syslog", "topology_events", "metrics_recent", "stp_history",
                "related_alerts", "mac_moves", "interface_flaps", "neighbors",
                "peer_evidence", "counter_spikes", "job_runs"):
        ev[key] = [{"payload": "z" * 400} for _ in range(12)]
    ev["config_diff_preview"] = "y" * 50_000
    digest = build_proof_digest({"id": 1}, ev, {"root_cause": "x"})
    assert len(digest) <= DIGEST_MAX_CHARS + 20  # cap + truncation marker
    assert digest.rstrip().endswith("[truncated]")


def test_proof_digest_tolerates_empty_inputs():
    digest = build_proof_digest({}, {}, None)
    assert digest.startswith("PROOF DIGEST")
    assert len(digest) < 200


def test_reason_sends_digest_not_raw_json(monkeypatch):
    client = LLMClient()
    captured: dict = {}

    class _FakeProvider:
        name = "fake"
        usable = True
        is_available = True
        _disabled_until = 0.0

        def complete(self, system, user, max_tokens=500):
            captured["user"] = user
            captured["system"] = system
            return '{"root_cause": "physical_layer_down", "confidence": 0.7}'

    client.providers = [_FakeProvider()]
    client._initialized = True

    out = client.reason(
        {"id": 42, "kind": "interface_down", "message": "Gi1/0/24 down"},
        _fat_evidence(),
        {"root_cause": "physical_layer_down", "confidence": 0.6},
    )
    assert out and out["root_cause"] == "physical_layer_down"
    user = captured["user"]
    assert "PROOF DIGEST" in user
    # well under the old 12k-char raw-JSON dump (7600 cap + short header)
    assert len(user) <= DIGEST_MAX_CHARS + 200
