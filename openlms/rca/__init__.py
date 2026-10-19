"""RCA (Root Cause Analysis) package — engine v2 (topology + temporal + hypotheses)."""
from .models import Conclusion, Event, Finding, ROOT_CAUSE_DEVICE_DOWN, ROOT_CAUSE_INDETERMINATE, ROOT_CAUSE_PRIORITY_CHANGE, ROOT_CAUSE_UPLINK_DOWN
from .rules import (
    rule_engine,
    register_rule,
    StpRootChangeRule,
    FallbackRule,
    HighMemRule,
    SyslogErrorRule,
    LLM_ENABLED,
    LLM_CONFIDENCE_THRESHOLD,
    llm_enabled,
    llm_confidence_threshold,
)
from .worker import rca_worker, start_rca_worker, stop_rca_worker
from .llm import get_llm_client, LLMClient
from .evidence import EvidenceBundle, EvidenceCollector, collect_evidence
from .engine import RCAEngine, rca_engine, analyze_alert, ENGINE_VERSION
from .topology_graph import TopologyGraph, build_topology_graph, get_topology_graph, invalidate_topology_cache
from .correlator import CorrelationResult, correlate_alert, EventCorrelator
from .hypothesis import Hypothesis, HypothesisRanker, rank_hypotheses
from .memory import remember as remember_incident, similar as similar_incidents, seed_from_db as seed_memory
from .realtime import start_realtime, stop_realtime, enqueue_alert

__all__ = [
    "Event",
    "Finding",
    "Conclusion",
    "ROOT_CAUSE_DEVICE_DOWN",
    "ROOT_CAUSE_INDETERMINATE",
    "ROOT_CAUSE_PRIORITY_CHANGE",
    "ROOT_CAUSE_UPLINK_DOWN",
    "rule_engine",
    "register_rule",
    "StpRootChangeRule",
    "FallbackRule",
    "HighMemRule",
    "SyslogErrorRule",
    "LLM_ENABLED",
    "LLM_CONFIDENCE_THRESHOLD",
    "llm_enabled",
    "llm_confidence_threshold",
    "rca_worker",
    "start_rca_worker",
    "stop_rca_worker",
    "get_llm_client",
    "LLMClient",
    "EvidenceBundle",
    "EvidenceCollector",
    "collect_evidence",
    "RCAEngine",
    "rca_engine",
    "analyze_alert",
    "ENGINE_VERSION",
    "TopologyGraph",
    "build_topology_graph",
    "get_topology_graph",
    "invalidate_topology_cache",
    "CorrelationResult",
    "correlate_alert",
    "EventCorrelator",
    "Hypothesis",
    "HypothesisRanker",
    "rank_hypotheses",
    "remember_incident",
    "similar_incidents",
    "seed_memory",
    "start_realtime",
    "stop_realtime",
    "enqueue_alert",
]
