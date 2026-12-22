"""Adapter contracts and entry_points plugin registry for Seralis."""

from __future__ import annotations

from abc import ABC, abstractmethod
from importlib.metadata import entry_points
from typing import Any, ClassVar

from pydantic import BaseModel, Field

from seralis.core.errors import AdapterNotFoundError, AdapterRegistrationError
from seralis.domain.models import AdapterResult, Capability, IpoeEvent, compute_sha256

ENTRYPOINT_GROUP = "seralis.adapters"


class AdapterMetadata(BaseModel):
    name: str
    version: str
    vendor: str
    supported_os: tuple[str, ...] = ()
    capabilities: tuple[Capability, ...] = ("offline_config_parse",)


class ParseContext(BaseModel):
    actor_identity: str = "seralis-cli-local"
    policy_ref: str = "ROE-OFFLINE-DEFAULT"
    filename: str | None = None
    offline_only: bool = True
    extra: dict[str, Any] = Field(default_factory=dict)


class BaseAdapter(ABC):
    """Base interface implemented by every vendor or protocol adapter."""

    metadata: ClassVar[AdapterMetadata]

    @abstractmethod
    def can_handle(self, raw_content: str, filename: str | None = None) -> bool:
        """Return True when this adapter can parse the supplied offline artifact."""

    @abstractmethod
    def parse_offline(self, raw_content: str, context: ParseContext) -> AdapterResult:
        """Parse offline configuration/export text into canonical Seralis records."""

    def run_offline(self, raw_content: str, context: ParseContext | None = None) -> AdapterResult:
        """Execute offline parsing and always prepend the engine's own IPOE event."""
        ctx = context or ParseContext()
        input_hash = compute_sha256(raw_content)
        result = self.parse_offline(raw_content, ctx)

        target = result.assets[0].external_id if result.assets else ctx.filename
        details: dict[str, Any] = {
            "adapter": self.metadata.name,
            "adapter_version": self.metadata.version,
            "filename": ctx.filename,
            "assets_count": len(result.assets),
            "crypto_findings_count": len(result.crypto_findings),
            "audit_findings_count": len(result.audit_findings),
            "adapter_events_count": len(result.ipoe_events),
        }
        if ctx.extra:
            details["context"] = ctx.extra
        result.ipoe_events.insert(
            0,
            IpoeEvent(
                actor_identity=ctx.actor_identity,
                policy_ref=ctx.policy_ref,
                action_type="offline_parse",
                target_ref=target,
                outcome="allowed",
                evidence_hash=input_hash,
                details=details,
            ),
        )
        return result


class AdapterRegistry:
    """Manages core and external adapter plugins discovered via entry points."""

    def __init__(self) -> None:
        self._adapters: dict[str, type[BaseAdapter]] = {}

    def register(self, adapter_cls: type[BaseAdapter], *, replace: bool = False) -> None:
        if not isinstance(adapter_cls, type) or not issubclass(adapter_cls, BaseAdapter):
            raise AdapterRegistrationError(f"{adapter_cls!r} must subclass BaseAdapter")
        name = adapter_cls.metadata.name
        if name in self._adapters and not replace:
            raise AdapterRegistrationError(f"Adapter '{name}' is already registered")
        self._adapters[name] = adapter_cls

    def discover_entrypoints(self, group: str = ENTRYPOINT_GROUP) -> int:
        """Load installed plugins and declarative config/vendors/*.yaml profiles."""
        loaded = 0
        for ep in entry_points(group=group):
            candidate = ep.load()
            self.register(candidate, replace=True)
            loaded += 1
        if group == ENTRYPOINT_GROUP:
            from seralis.parsers.declarative import load_declarative_vendor_adapters

            for adapter_cls in load_declarative_vendor_adapters():
                if adapter_cls.metadata.name not in self._adapters:
                    self.register(adapter_cls, replace=False)
                    loaded += 1
        return loaded

    def get(self, name: str) -> BaseAdapter:
        if name not in self._adapters:
            raise AdapterNotFoundError(f"Adapter '{name}' is not registered")
        return self._adapters[name]()

    def list_adapters(self) -> list[AdapterMetadata]:
        return [cls.metadata for cls in self._adapters.values()]

    def detect(self, raw_content: str, filename: str | None = None) -> BaseAdapter | None:
        for cls in self._adapters.values():
            instance = cls()
            if instance.can_handle(raw_content, filename=filename):
                return instance
        return None

    def parse_auto(
        self,
        raw_content: str,
        context: ParseContext | None = None,
    ) -> AdapterResult:
        ctx = context or ParseContext()
        adapter = self.detect(raw_content, filename=ctx.filename)
        if adapter is None:
            raise AdapterNotFoundError(
                f"No registered adapter could handle artifact (filename={ctx.filename!r})"
            )
        return adapter.run_offline(raw_content, ctx)
