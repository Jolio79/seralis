"""Sandboxed declarative rule engine backed strictly by cel-python (SG-01: zero eval)."""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import celpy
import yaml
from celpy.adapter import json_to_cel

from seralis.core.errors import GuardViolationError
from seralis.core.resources import resource_path
from seralis.domain import AuditFinding
from seralis.remediation import build_remediation_plan
from seralis.rules.schema import RuleDefinition, RulePack

DEFAULT_RULES_DIR = resource_path("config", "rules")

_FORBIDDEN_CEL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"__[a-zA-Z0-9_]+__"),
    re.compile(r"\beval\s*\("),
    re.compile(r"\bexec\s*\("),
    re.compile(r"\bimport\b"),
    re.compile(r"\blambda\b"),
)


def _assert_safe_cel_expression(expression: str) -> None:
    """Reject Python-style dynamic code injection attempts with SG-01 before compilation."""
    for pat in _FORBIDDEN_CEL_PATTERNS:
        if pat.search(expression):
            raise GuardViolationError(
                "SG-01",
                f"Rule rejected: not CEL, or a forbidden call ({pat.pattern}).",
            )


class CelRuleEngine:
    """Loads YAML rules and evaluates them strictly via cel-python (non-Turing-complete)."""

    def __init__(self, rules: list[RuleDefinition]) -> None:
        self._env = celpy.Environment()
        self._compiled: list[tuple[RuleDefinition, Any]] = []
        for rule in rules:
            self._compiled.append((rule, self._compile_expression(rule.condition_cel)))

    def _compile_expression(self, expression: str) -> Any:
        _assert_safe_cel_expression(expression)
        try:
            ast = self._env.compile(expression)
            return self._env.program(ast)
        except Exception as exc:
            raise GuardViolationError(
                "SG-01",
                f"Rule rejected: invalid CEL expression ({exc}).",
            ) from exc

    @classmethod
    def from_directory(cls, rules_dir: Path | None = None) -> CelRuleEngine:
        target_dir = rules_dir or DEFAULT_RULES_DIR
        rules: list[RuleDefinition] = []
        for yaml_file in sorted(target_dir.glob("*.yaml")):
            raw_obj = yaml.safe_load(yaml_file.read_text(encoding="utf-8"))
            pack = RulePack.model_validate(raw_obj)
            rules.extend(pack.rules)
        return cls(rules)

    @property
    def rules(self) -> list[RuleDefinition]:
        return [rule for rule, _ in self._compiled]

    def evaluate(
        self,
        *,
        adapter_name: str,
        asset_external_id: str,
        facts: dict[str, Any],
    ) -> list[AuditFinding]:
        activation = {"facts": json_to_cel(facts)}
        findings: list[AuditFinding] = []

        for rule, program in self._compiled:
            if adapter_name not in rule.vendors:
                continue
            try:
                matched = bool(program.evaluate(activation))
            except Exception as exc:
                raise GuardViolationError(
                    "SG-01",
                    f"CEL evaluation error in rule {rule.id}: {exc}",
                ) from exc

            if not matched:
                continue

            vendor_spec = rule.remediation_by_vendor[adapter_name]
            plan = build_remediation_plan(
                vendor=str(facts.get("vendor", adapter_name)),
                category=rule.category,
                commands=vendor_spec.commands,
                rollback=vendor_spec.rollback,
                risk=vendor_spec.risk,
            )
            findings.append(
                AuditFinding(
                    rule_id=rule.id,
                    asset_external_id=asset_external_id,
                    category=rule.category,
                    severity=rule.severity,
                    title=rule.title,
                    description=rule.description,
                    remediation=vendor_spec.summary,
                    evidence_level="observed",
                    evidence={"rule_condition_cel": rule.condition_cel, "adapter": adapter_name},
                    remediation_plan=plan,
                )
            )
        return findings


@lru_cache(maxsize=1)
def get_default_rule_engine() -> CelRuleEngine:
    """Return a cached CelRuleEngine loaded from config/rules/*.yaml."""
    return CelRuleEngine.from_directory()
