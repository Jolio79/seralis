"""Declarative CEL rule engine package."""

from __future__ import annotations

from seralis.rules.engine import DEFAULT_RULES_DIR, CelRuleEngine, get_default_rule_engine
from seralis.rules.schema import RuleDefinition, RulePack, VendorRemediationSpec

__all__ = [
    "DEFAULT_RULES_DIR",
    "CelRuleEngine",
    "RuleDefinition",
    "RulePack",
    "VendorRemediationSpec",
    "get_default_rule_engine",
]
