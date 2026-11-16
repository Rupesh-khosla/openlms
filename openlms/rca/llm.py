"""LLM client for RCA — local Ollama with structured reasoning (not just summarization)."""
from __future__ import annotations

import json
import logging
import os
import re
import time
from abc import ABC, abstractmethod
from typing import Any

log = logging.getLogger("openlms.rca.llm")


def _env_int(name: str, default: int) -> int:
    try:
        return int(str(os.getenv(name, "") or default))
    except ValueError:
        return default


def _resolve_ollama() -> tuple[str | None, str | None]:
    """Resolve (base_url, model): DB setting override > env > None.

    Settings-driven brain: `rca.ollama_model` / `rca.ollama_url` (Settings UI)
    win over OLLAMA_MODEL / OLLAMA_URL env vars; provider defaults remain the
    final fallback. Settings lookup is best-effort — a missing DB must not
    break provider registration.
    """
    url = model = None
    try:
        from ..services.settings import get_setting_override
        url = (get_setting_override("rca.ollama_url") or "").strip() or None
        model = (get_setting_override("rca.ollama_model") or "").strip() or None
    except Exception as exc:
        log.debug("settings lookup skipped for ollama config: %s", exc)
    url = url or (os.getenv("OLLAMA_URL") or "").strip() or None
    model = model or (os.getenv("OLLAMA_MODEL") or "").strip() or None
    return url, model


class LLMProvider(ABC):
    """Abstract base class for LLM providers (local Ollama only)."""

    _disabled_until: float = 0.0

    @abstractmethod
    def complete(self, system: str, user: str, max_tokens: int = 500) -> str:
        """Generate completion from system+user messages."""

    def summarize(self, prompt: str, max_tokens: int = 200) -> str:
        return self.complete(
            "You are a network engineer. Write concise 2-3 sentence RCA summaries.",
            prompt,
            max_tokens=max_tokens,
        )

    @property
    @abstractmethod
    def name(self) -> str:
        """Provider name for logging."""

    @property
    @abstractmethod
    def is_available(self) -> bool:
        """Check if provider is configured and available."""

    @property
    def usable(self) -> bool:
        """Configured AND not inside a cooldown window."""
        if time.time() < self._disabled_until:
            return False
        return self.is_available


class OllamaProvider(LLMProvider):
    """Ollama local inference."""

    def __init__(self, base_url: str | None = None, model: str | None = None):
        self.base_url = (base_url or os.getenv("OLLAMA_URL") or "http://localhost:11434").rstrip("/")
        self.model = model or os.getenv("OLLAMA_MODEL") or "qwen3:0.6b"

    @property
    def name(self) -> str:
        return f"Ollama({self.model})"

    @property
    def is_available(self) -> bool:
        try:
            import requests
            resp = requests.get(f"{self.base_url}/api/tags", timeout=2)
            if resp.status_code == 200:
                models = [m["name"] for m in resp.json().get("models", [])]
                return any(self.model in m for m in models)
        except Exception:
            pass
        return False

    def complete(self, system: str, user: str, max_tokens: int = 500) -> str:
        if not self.is_available:
            raise RuntimeError("Ollama not available or model not loaded")
        import requests
        # Local CPU inference needs far more headroom than a cloud API:
        # a cold model load plus a 1200-token RCA answer measured 40s+ on
        # the target box (qwen3:0.6b). Bounded by rca.llm_timeout_seconds.
        timeout = _env_int("OLLAMA_TIMEOUT", 180)
        try:
            from ..services.settings import get_setting_override
            override = (get_setting_override("rca.llm_timeout_seconds") or "").strip()
            if override:
                timeout = max(10, min(900, int(override)))
        except Exception:
            pass
        options = {"num_predict": max_tokens, "temperature": 0.1, "num_ctx": 4096}
        # qwen3 hybrid-thinking models burn the whole token budget on
        # reasoning prose unless disabled (835 tok thinking vs 300 tok JSON).
        extra = {"think": False} if "qwen3" in self.model else {}
        try:
            # Prefer chat API when available
            resp = requests.post(
                f"{self.base_url}/api/chat",
                json={
                    "model": self.model,
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": user},
                    ],
                    "stream": False,
                    "options": options,
                    **extra,
                },
                timeout=timeout,
            )
            if resp.status_code == 200:
                data = resp.json()
                msg = data.get("message", {})
                content = msg.get("content") if isinstance(msg, dict) else ""
                if content:
                    return content.strip()
            # Fallback: generate API
            resp = requests.post(
                f"{self.base_url}/api/generate",
                json={
                    "model": self.model,
                    "prompt": f"{system}\n\n{user}",
                    "stream": False,
                    "options": options,
                    **extra,
                },
                timeout=timeout,
            )
            resp.raise_for_status()
            return resp.json().get("response", "").strip()
        except Exception as e:
            log.error("Ollama completion failed: %s", e)
            raise


REASON_SYSTEM = """You are a senior network reliability engineer performing root-cause analysis.
You will receive an alert, a deterministic candidate, and a PROOF DIGEST of the
structured evidence collected by the monitoring system.

Respond with ONLY a JSON object (no markdown fences, no prose outside JSON) with keys:
- "root_cause": short snake_case cause id (e.g. uplink_failure, device_down, config_misconfiguration, stp_loop, cpu_saturation, indeterminate)
- "confidence": number 0.0-1.0
- "summary": 2-4 sentence operational summary for the on-call engineer
- "recommendation": concrete immediate next step (what to do now)
- "rationale": 1-2 sentences explaining which evidence led to this conclusion
- "problem": one clear sentence — what broke
- "when": when it started / was first observed (use evidence timestamps)
- "impact": what is affected (device, interface, VLAN, users/traffic)
- "why": root-cause explanation in plain English (mechanism, not just a label)
- "solution": what to do to restore service
- "how": 2-4 concrete numbered or step-like actions to fix and verify
- "confidence_basis": array of short strings listing independent evidence sources that support this conclusion (e.g. ["syslog", "related alerts", "config diff"])

Rules:
- Prefer causes supported by multiple independent evidence sources named in the digest.
- If evidence is weak or contradictory, lower confidence and use "indeterminate".
- Never invent devices, interfaces, or events not present in the digest.
- Be specific: name interfaces, VLANs, devices from the digest when relevant.
- Prefer high confidence only when multiple independent sources agree.
"""

# ~2k tokens at the usual ~4 chars/token — the whole prompt must stay small
# on the CPU-only local model (qwen3:0.6b measured 27-40s per call).
DIGEST_MAX_CHARS = 7600


def build_proof_digest(
    alert: dict[str, Any],
    evidence: dict[str, Any] | None,
    candidate: dict[str, Any] | None = None,
    max_chars: int = DIGEST_MAX_CHARS,
) -> str:
    """Compact, proof-first digest of alert+evidence+candidate for reason().

    Deterministic budget: each evidence section is capped by row count AND
    per-row width, then the whole digest is hard-capped at `max_chars`
    (~2k tokens). Contains only high-signal proof material — no raw config
    dumps beyond a short preview, no unbounded lists.
    """
    def j(x: Any) -> str:
        return json.dumps(x, default=str, ensure_ascii=False, separators=(",", ":"))

    def rows(key: str, n: int, rowcap: int = 170) -> str:
        vals = ev.get(key)
        if not vals or not isinstance(vals, list):
            return ""
        total = len(vals)
        out = []
        for r in vals[:n]:
            s = j(r)
            out.append(s if len(s) <= rowcap else s[:rowcap] + "...")
        more = f" (+{total - n} more)" if total > n else ""
        return "; ".join(out) + more

    ev = evidence or {}
    lines: list[str] = ["PROOF DIGEST"]
    lines.append("alert: " + j(alert))
    if candidate:
        lines.append("candidate: " + j(candidate))
    if ev.get("device"):
        lines.append("device: " + j(ev["device"]))

    quality = ev.get("evidence_quality")
    lines.append(
        "quality: "
        f"score={quality} config_certainty={ev.get('config_certainty')} "
        f"reboot_suspected={bool(ev.get('reboot_suspected'))}"
    )

    # high-signal proof sections, in evidence-weight order
    sections = (
        ("syslog", "syslog", 6, 200),
        ("flaps", "interface_flaps", 5, 170),
        ("counter_spikes", "counter_spikes", 5, 170),
        ("peer", "peer_evidence", 4, 170),
        ("topology", "topology_events", 4, 170),
        ("stp", "stp_history", 4, 170),
        ("related_alerts", "related_alerts", 4, 140),
        ("mac_moves", "mac_moves", 3, 140),
        ("metrics", "metrics_recent", 4, 140),
        ("neighbors", "neighbors", 4, 140),
        ("job_runs", "job_runs", 3, 140),
    )
    for label, key, n, cap in sections:
        body = rows(key, n, cap)
        if body:
            lines.append(f"{label}: {body}")

    if ev.get("config_diff_stats"):
        lines.append("config_diff_stats: " + j(ev["config_diff_stats"]))
    preview = ev.get("config_diff_preview")
    if preview:
        lines.append("config_diff: " + str(preview)[:600])
    if ev.get("notes"):
        lines.append("notes: " + "; ".join(str(x)[:120] for x in ev["notes"][:6]))

    digest = "\n".join(lines)
    if len(digest) > max_chars:
        digest = digest[:max_chars].rstrip() + "\n[truncated]"
    return digest


class LLMClient:
    """Local-Ollama LLM client with fallback chain + structured RCA reasoning."""

    def __init__(self):
        self.providers: list[LLMProvider] = []
        self._initialized = False
        self._reason_cache: dict[str, Any] = {}
        self.last_provider: str | None = None

    def _init_providers(self) -> None:
        if self._initialized:
            return
        self._initialized = True

        ollama_url, ollama_model = _resolve_ollama()
        ollama = OllamaProvider(base_url=ollama_url, model=ollama_model)
        if ollama.is_available:
            self.providers.append(ollama)
            log.info("LLM provider available: %s", ollama.name)

        # Extra local models if present (llama3.1:8b dropped — needs more
        # RAM than the 7.4 GB target box has free while the model runs).
        for model in ("gemma2:2b", "llama3.2:3b"):
            alt = OllamaProvider(base_url=ollama_url, model=model)
            if alt.is_available:
                self.providers.append(alt)
                log.info("LLM provider available: %s", alt.name)

        if not self.providers:
            log.warning("No LLM providers available - RCA LLM reasoning disabled")

    @property
    def is_available(self) -> bool:
        self._init_providers()
        return len(self.providers) > 0

    @property
    def has_usable(self) -> bool:
        """At least one provider is configured AND not in cooldown.

        Rules gate on this so an unavailable model goes straight to the
        deterministic narrative instead of walking the chain once per
        alert.
        """
        self._init_providers()
        return any(p.usable for p in self.providers)

    def complete(self, system: str, user: str, max_tokens: int = 500) -> str | None:
        self._init_providers()
        for provider in self.providers:
            if not provider.usable:
                continue
            try:
                result = provider.complete(system, user, max_tokens=max_tokens)
            except Exception as e:
                log.warning("Provider %s failed: %s", provider.name, e)
                continue
            if result:
                log.info("LLM completion by %s (%d chars)", provider.name, len(result))
                return result
            # Empty content (e.g. thinking-only reply) must not
            # short-circuit the fallback chain.
            log.warning("Provider %s returned empty result", provider.name)
        return None

    def summarize(self, prompt: str, max_tokens: int = 200) -> str | None:
        return self.complete(
            "You are a network engineer. Write concise 2-3 sentence RCA summaries.",
            prompt,
            max_tokens=max_tokens,
        )

    def reason(
        self,
        alert: dict[str, Any],
        evidence: dict[str, Any],
        candidate: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        """Structured RCA judgment. Returns dict or None if no provider.

        Expected return keys: root_cause, confidence, summary, recommendation, rationale,
        problem, when, impact, why, solution, how, confidence_basis
        """
        if not self.is_available:
            return None

        user = (
            "Analyze this network alert using the PROOF DIGEST below and "
            "return the JSON RCA object.\n\n"
            + build_proof_digest(alert, evidence, candidate)
        )
        # Try each provider until one yields parseable JSON: an HTTP-success
        # response (e.g. router-served safety/model chatter) is not enough.
        parsed: dict[str, Any] | None = None
        self.last_provider = None
        self._init_providers()
        for provider in self.providers:
            if not provider.usable:
                continue
            try:
                raw = provider.complete(REASON_SYSTEM, user, max_tokens=1200)
            except Exception as e:
                log.warning("Provider %s failed: %s", provider.name, e)
                continue
            if not raw:
                continue
            log.info("LLM completion by %s (%d chars)", provider.name, len(raw))
            parsed = _parse_json_object(raw)
            if parsed:
                self.last_provider = provider.name
                break
            log.warning("LLM reason returned non-JSON output from %s", provider.name)
        if not parsed:
            return None
        return _sanitize_reason(parsed)


def _parse_json_object(text: str) -> dict | None:
    """Extract first JSON object from LLM output (handles ```json fences)."""
    if not text:
        return None
    # strip fences
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if fence:
        try:
            return json.loads(fence.group(1))
        except json.JSONDecodeError:
            pass
    # first brace block
    start = text.find("{")
    end = text.rfind("}")
    if start >= 0 and end > start:
        try:
            return json.loads(text[start : end + 1])
        except json.JSONDecodeError:
            pass
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def _sanitize_reason(d: dict) -> dict:
    out = {
        "root_cause": str(d.get("root_cause") or "indeterminate")[:64],
        "summary": str(d.get("summary") or "")[:1000],
        "recommendation": str(d.get("recommendation") or "")[:1000],
        "rationale": str(d.get("rationale") or "")[:800],
        "problem": str(d.get("problem") or "")[:600],
        "when": str(d.get("when") or "")[:300],
        "impact": str(d.get("impact") or "")[:600],
        "why": str(d.get("why") or "")[:800],
        "solution": str(d.get("solution") or "")[:800],
        "how": str(d.get("how") or "")[:1000],
    }
    basis = d.get("confidence_basis")
    if isinstance(basis, list):
        out["confidence_basis"] = [str(x)[:80] for x in basis if x][:8]
    else:
        out["confidence_basis"] = []
    try:
        conf = float(d.get("confidence", 0.5))
    except (TypeError, ValueError):
        conf = 0.5
    out["confidence"] = max(0.0, min(1.0, conf))
    return out


# Lazy global client — no import-time network probes
_llm_client: LLMClient | None = None


def get_llm_client() -> LLMClient:
    """Get global LLM client instance (lazy init)."""
    global _llm_client
    if _llm_client is None:
        _llm_client = LLMClient()
    return _llm_client
