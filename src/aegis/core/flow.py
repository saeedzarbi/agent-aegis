"""Conservative, session-scoped information flow state (no payload storage)."""

from dataclasses import dataclass, field
from uuid import uuid4

from aegis.core.models import ThreatLevel, ThreatSignal
from aegis.core.policy import FlowPolicy


@dataclass
class FlowSession:
    # First approved source of each label, retained for audit/explanation.
    origins: dict[str, tuple[str, str]] = field(default_factory=dict)
    pending: tuple[str, str] | None = None

    def preflight(self, flow: FlowPolicy | None) -> list[ThreatSignal]:
        if self.pending is not None:
            return [flow_block("flow_pending_call", "Previous tool call has not completed")]
        if flow is None:
            return [flow_block("flow_unclassified_tool", "Tool has no trusted flow declaration")]
        forbidden = self.origins.keys() - flow.accepts
        if forbidden:
            return [
                flow_block(
                    "flow_label_denied",
                    f"Tool cannot receive labels: {', '.join(sorted(forbidden))}",
                )
            ]
        return []

    def authorize(self, tool: str, decision_id: str, flow: FlowPolicy) -> None:
        # Mark exposure at authorization, BEFORE the tool executes. Even a failed
        # or lost result may have exposed the data; no implicit downgrade.
        for label in flow.produces:
            self.origins.setdefault(label, (tool, decision_id))
        self.pending = (tool, decision_id)

    def matches_output(self, tool: str, decision_id: str | None) -> bool:
        return self.pending is not None and self.pending == (tool, decision_id)

    def audit_metadata(self) -> dict:
        return {
            "labels": sorted(self.origins),
            "origins": {
                label: {"tool": tool, "decision_id": decision}
                for label, (tool, decision) in sorted(self.origins.items())
            },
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
