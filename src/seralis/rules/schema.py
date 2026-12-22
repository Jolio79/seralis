"""Pydantic v2 schema for declarative YAML security rules evaluated via cel-python."""

from __future__ import annotations

from pydantic import BaseModel, Field

from seralis.domain import RemediationRisk, Severity


class VendorRemediationSpec(BaseModel):
    summary: str
    risk: RemediationRisk
    commands: list[str] = Field(min_length=1)
    rollback: list[str] = Field(min_length=1)


class RuleDefinition(BaseModel):
    id: str
    vendors: list[str] = Field(min_length=1)
    category: str
    severity: Severity
    title: str
    description: str
    condition_cel: str
    remediation_by_vendor: dict[str, VendorRemediationSpec]


class RulePack(BaseModel):
    schema_version: str = "1.0"
    rules: list[RuleDefinition]
