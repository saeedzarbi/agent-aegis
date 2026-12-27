from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator


class FlowPolicy(BaseModel):
    """Trusted declarations; never supplied by the agent or the tool itself."""

    model_config = ConfigDict(extra="forbid")
    accepts: set[str]
    produces: set[str]


class StatefulPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = False
    labels: set[str] = Field(default_factory=set)


class ToolPolicy(BaseModel):
    name: str
    allowed: bool = True
    max_calls_per_session: int = 50
    blocked_argument_keys: list[str] = Field(default_factory=list)
    allowed_domains: list[str] = Field(default_factory=list)
    max_output_chars: int | None = None
    output_injection_block_level: str | None = None
    flow: FlowPolicy | None = None


class SensitiveDataPolicy(BaseModel):
    """PII/PCI detection before data reaches external LLMs or APIs."""

    enabled: bool = False
    mode: str = "block"  # block | mask
    scan_user_input: bool = True
    scan_tool_arguments: bool = True
    scan_tool_outputs: bool = True


class TenantPolicy(BaseModel):
    tenant_id: str
    allowed_tools: list[str] = Field(default_factory=list)
    deny_tools: list[str] = Field(default_factory=list)
    tools: list[ToolPolicy] = Field(default_factory=list)
    stateful: StatefulPolicy = Field(default_factory=StatefulPolicy)

    @model_validator(mode="after")
    def validate_flow(self) -> TenantPolicy:
        if not self.stateful.enabled:
            if self.stateful.labels or any(tool.flow is not None for tool in self.tools):
                raise ValueError("flow declarations require stateful.enabled")
            return self
        if not self.stateful.labels or any(not label.strip() for label in self.stateful.labels):
            raise ValueError("stateful policy requires nonempty labels")
        specs = {tool.name: tool for tool in self.tools}
        if len(specs) != len(self.tools):
            raise ValueError("duplicate tool specs in stateful policy")
        for name in set(self.allowed_tools) - set(self.deny_tools):
            spec = specs.get(name)
            if spec is None or spec.flow is None:
                raise ValueError(f"stateful tool {name!r} requires explicit flow declaration")
        for spec in self.tools:
            if spec.flow and not (
                spec.flow.accepts | spec.flow.produces
            ) <= self.stateful.labels:
                raise ValueError(f"unknown flow label in {spec.name!r}")
        return self


class Policy(BaseModel):
    """Declarative guard policy (YAML-friendly)."""

    version: int = 1
    default_tenant: str = "default"
    injection_block_level: str = "medium"
    output_injection_block_level: str | None = None
    sensitive_data: SensitiveDataPolicy = Field(default_factory=SensitiveDataPolicy)
    tenants: list[TenantPolicy] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_tenants(self) -> Policy:
        if len({tenant.tenant_id for tenant in self.tenants}) != len(self.tenants):
            raise ValueError("duplicate tenant IDs")
        return self

    def tenant(self, tenant_id: str) -> TenantPolicy:
        for t in self.tenants:
            if t.tenant_id == tenant_id:
                return t
        return TenantPolicy(tenant_id=tenant_id)

    def tool_allowed(self, tenant_id: str, tool_name: str) -> bool:
        """Fail-closed: empty ``allowed_tools`` denies all tools for the tenant."""
        tp = self.tenant(tenant_id)
        if tool_name in tp.deny_tools:
            return False
        if not tp.allowed_tools:
            return False
        if tool_name not in tp.allowed_tools:
            return False
        for spec in tp.tools:
            if spec.name == tool_name:
                return spec.allowed
        return True

    def tool_spec(self, tenant_id: str, tool_name: str) -> ToolPolicy | None:
        for spec in self.tenant(tenant_id).tools:
            if spec.name == tool_name:
                return spec
        return None

    @classmethod
    def from_yaml(cls, path: str | Path) -> Policy:
        data: dict[str, Any] = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        return cls.model_validate(data)

    @classmethod
    def default_demo(cls) -> Policy:
        return cls.model_validate(
            {
                "version": 1,
                "tenants": [
                    {
                        "tenant_id": "default",
                        "allowed_tools": [
                            "search_docs",
                            "send_email",
                            "query_records",
                            "http_fetch",
                        ],
                        "tools": [
                            {
                                "name": "send_email",
                                "max_calls_per_session": 5,
                                "blocked_argument_keys": ["bcc", "attachments"],
                            },
                            {
                                "name": "http_fetch",
                                "allowed_domains": ["api.github.com", "docs.python.org"],
                            },
                        ],
                    }
                ],
            }
        )
