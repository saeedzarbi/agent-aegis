"""Conservative information flow state (no payload storage)."""

from dataclasses import dataclass, field
from uuid import uuid4

from aegis.core.models import ThreatLevel, ThreatSignal
from aegis.core.policy import FlowPolicy

OriginMap = dict[str, tuple[str, str]]
ROOT_CONTEXT = "default"
MAX_CONTEXTS = 64


@dataclass
class FlowSession:
    # Default context conservatively aggregates all authorized exposures.
    origins: OriginMap = field(default_factory=dict)
    contexts: dict[str, OriginMap] = field(default_factory=dict)
    pending: tuple[str, str, str] | None = None
    started: bool = False

    def labels(self, context_id: str | None) -> OriginMap | None:
        if context_id is None or context_id == ROOT_CONTEXT:
            return self.origins
        return self.contexts.get(context_id)

    def create_context(self, parents: list[str]) -> str:
        """Trusted host registers independent roots or derived snapshots."""
        if self.pending is not None:
            raise ValueError("cannot register context while a tool is in flight")
        if len(self.contexts) >= MAX_CONTEXTS:
            raise RuntimeError("stateful context capacity reached")
        if not parents and self.started:
            raise ValueError("independent contexts must be declared before first authorization")
        inherited: OriginMap = {}
        for parent in parents:
            source = self.labels(parent)
            if source is None:
                raise ValueError("unknown parent context")
            for label, origin in source.items():
                inherited.setdefault(label, origin)
        context_id = str(uuid4())
        self.contexts[context_id] = inherited
        return context_id

    def preflight(
        self, flow: FlowPolicy | None, context_id: str | None = None
    ) -> list[ThreatSignal]:
        if self.pending is not None:
            return [flow_block("flow_pending_call", "Previous tool call has not completed")]
        origins = self.labels(context_id)
        if origins is None:
            return [flow_block("flow_unknown_context", "No registered context")]
        if flow is None:
            return [flow_block("flow_unclassified_tool", "Tool has no trusted flow declaration")]
        forbidden = origins.keys() - flow.accepts
        if forbidden:
            return [
                flow_block(
                    "flow_label_denied",
                    f"Tool cannot receive labels: {', '.join(sorted(forbidden))}",
                )
            ]
        return []

    def authorize(
        self, tool: str, decision_id: str, flow: FlowPolicy, context_id: str | None = None
    ) -> None:
        origins = self.labels(context_id)
        assert origins is not None
        # Mark exposure at authorization, BEFORE the tool executes. Even a failed
        # or lost result may have exposed the data; no implicit downgrade.
        for label in flow.produces:
            origins.setdefault(label, (tool, decision_id))
            self.origins.setdefault(label, (tool, decision_id))
        self.started = True
        self.pending = (tool, decision_id, context_id or ROOT_CONTEXT)

    def matches_output(
        self, tool: str, decision_id: str | None, context_id: str | None = None
    ) -> bool:
        return (
            self.pending is not None
            and self.pending == (tool, decision_id, context_id or ROOT_CONTEXT)
            and context_id != ""
        )

    def audit_metadata(self, context_id: str | None = None) -> dict:
        origins = self.labels(context_id) or {}
        return {
            "context_id": ROOT_CONTEXT if context_id is None else context_id,
            "labels": sorted(origins),
            "origins": {
                label: {"tool": tool, "decision_id": decision}
                for label, (tool, decision) in sorted(origins.items())
            },
            "session_labels": sorted(self.origins),
        }


class FlowSessions:
    """Bounded, process-local store. Never evict active state automatically."""

    def __init__(self, capacity: int = 1024) -> None:
        self.capacity = capacity
        self._active: dict[tuple[str, str], FlowSession] = {}

    def open(self, tenant_id: str) -> str:
        if len(self._active) >= self.capacity:
            raise RuntimeError("stateful session capacity reached")
        session_id = str(uuid4())
        self._active[(tenant_id, session_id)] = FlowSession()
        return session_id

    def get(self, tenant_id: str, session_id: str) -> FlowSession | None:
        return self._active.get((tenant_id, session_id))

    def close(self, tenant_id: str, session_id: str) -> bool:
        return self._active.pop((tenant_id, session_id), None) is not None


def flow_block(rule: str, message: str) -> ThreatSignal:
    return ThreatSignal(rule_id=rule, level=ThreatLevel.CRITICAL, message=message)
