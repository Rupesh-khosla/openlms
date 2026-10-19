"""LLM provider configuration tests — no network calls. Ollama-only."""
from __future__ import annotations


def test_empty_result_falls_through(monkeypatch):
    from openlms.rca.llm import LLMClient, OllamaProvider

    monkeypatch.setattr(
        OllamaProvider, "is_available", property(lambda self: True)
    )
    client = LLMClient()
    first = OllamaProvider(model="m1")
    second = OllamaProvider(model="m2")
    monkeypatch.setattr(first, "complete", lambda *a, **kw: "")
    monkeypatch.setattr(second, "complete", lambda *a, **kw: "answer")
    client.providers = [first, second]
    client._initialized = True
    assert client.complete("s", "u") == "answer"


def test_client_skips_cooling_provider(monkeypatch):
    from openlms.rca.llm import LLMClient, OllamaProvider

    monkeypatch.setattr(
        OllamaProvider, "is_available", property(lambda self: True)
    )
    client = LLMClient()
    cold = OllamaProvider(model="cold")
    warm = OllamaProvider(model="warm")
    touched = {"cold": 0}

    def cold_complete(*a, **kw):
        touched["cold"] += 1
        return "no"

    monkeypatch.setattr(cold, "complete", cold_complete)
    cold._disabled_until = float("inf")
    monkeypatch.setattr(warm, "complete", lambda *a, **kw: "answer")
    client.providers = [cold, warm]
    client._initialized = True

    assert client.complete("s", "u") == "answer"
    assert touched["cold"] == 0                 # skipped, not merely caught


def test_has_usable_false_when_all_providers_cooling(monkeypatch):
    from openlms.rca.llm import LLMClient, OllamaProvider

    monkeypatch.setattr(
        OllamaProvider, "is_available", property(lambda self: True)
    )
    client = LLMClient()
    a = OllamaProvider(model="a")
    b = OllamaProvider(model="b")
    a._disabled_until = float("inf")
    b._disabled_until = float("inf")
    client.providers = [a, b]
    client._initialized = True

    assert client.is_available is True          # configured…
    assert client.has_usable is False           # …but all in cooldown
    b._disabled_until = 0.0
    assert client.has_usable is True


def test_cloud_env_completely_ignored(monkeypatch):
    """Cloud credentials in the environment must register nothing —
    only the configured local Ollama model is ever a provider."""
    from openlms.rca.llm import LLMClient, OllamaProvider

    monkeypatch.setenv("GEMINI_API_KEY", "g-key")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-3.8-flash,gemini-flash-latest")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://openrouter.ai/api/v1")
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setenv("OPENAI_MODEL", "a/one:free, b/two:free")
    monkeypatch.setenv("GROQ_API_KEY", "g-key")
    monkeypatch.delenv("LLM_LOCAL_ONLY", raising=False)
    monkeypatch.setenv("OLLAMA_MODEL", "qwen3:0.6b")
    monkeypatch.setattr(
        OllamaProvider, "is_available",
        property(lambda self: self.model == "qwen3:0.6b"),
    )
    client = LLMClient()
    client._init_providers()

    assert [p.name for p in client.providers] == ["Ollama(qwen3:0.6b)"]
    assert client.is_available is True
    assert client.has_usable is True
    # gates on is_available → rules falls through to the deterministic
    # engine when Ollama is absent, regardless of cloud env keys
    monkeypatch.setattr(
        OllamaProvider, "is_available", property(lambda self: False)
    )
    client2 = LLMClient()
    client2._init_providers()
    assert client2.providers == []
    assert client2.reason({"id": 1}, {}, None) is None


def test_ollama_payload_disables_thinking_and_bounds_context(monkeypatch):
    import requests as requests_mod

    from openlms.rca.llm import OllamaProvider

    monkeypatch.setattr(OllamaProvider, "is_available", property(lambda self: True))
    calls: list[dict] = []

    class _Resp:
        status_code = 200

        def json(self):
            return {"message": {"content": "hello"}}

    def fake_post(url, json=None, timeout=None):
        calls.append({"url": url, "payload": json, "timeout": timeout})
        return _Resp()

    monkeypatch.setattr(requests_mod, "post", fake_post)

    out = OllamaProvider(model="qwen3:0.6b").complete("sys", "usr", max_tokens=1200)
    assert out == "hello"
    payload = calls[0]["payload"]
    assert payload["think"] is False          # qwen3 must not burn budget on reasoning
    assert payload["options"]["num_ctx"] == 4096
    assert payload["options"]["num_predict"] == 1200
    assert calls[0]["timeout"] == 180         # local inference needs >45s headroom

    # non-thinking models get no think key (unknown-model safety)
    OllamaProvider(model="phi4-mini:3.8b").complete("sys", "usr")
    assert "think" not in calls[1]["payload"]


def test_ollama_timeout_env_override(monkeypatch):
    import requests as requests_mod

    from openlms.rca.llm import OllamaProvider

    monkeypatch.setenv("OLLAMA_TIMEOUT", "60")
    monkeypatch.setattr(OllamaProvider, "is_available", property(lambda self: True))
    captured: dict = {}

    class _Resp:
        status_code = 200

        def json(self):
            return {"message": {"content": "x"}}

    def fake_post(url, json=None, timeout=None):
        captured["timeout"] = timeout
        return _Resp()

    monkeypatch.setattr(requests_mod, "post", fake_post)
    OllamaProvider(model="qwen3:0.6b").complete("s", "u")
    assert captured["timeout"] == 60


def test_reason_records_answering_provider(monkeypatch):
    from openlms.rca.llm import LLMClient, OllamaProvider

    monkeypatch.setattr(
        OllamaProvider, "is_available", property(lambda self: True)
    )
    client = LLMClient()
    good = OllamaProvider(model="good")
    monkeypatch.setattr(
        good, "complete",
        lambda *a, **kw: '{"root_cause": "x", "confidence": 0.5}',
    )
    client.providers = [good]
    client._initialized = True

    assert client.reason({"id": 1}, {}, None) is not None
    assert client.last_provider == "Ollama(good)"

    # non-JSON output → no answer, marker reset (never leaks a stale name)
    bad = OllamaProvider(model="bad")
    monkeypatch.setattr(bad, "complete", lambda *a, **kw: "not json")
    client.providers = [bad]
    assert client.reason({"id": 1}, {}, None) is None
    assert client.last_provider is None
