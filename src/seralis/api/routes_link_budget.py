"""Clear-sky link budget route (CLI == API, SG-06)."""

from __future__ import annotations

from fastapi import APIRouter

from seralis.link_budget import LinkBudgetRequest, LinkBudgetResult, compute_link_budget

router = APIRouter(prefix="/api/v1", tags=["telecom"])


@router.post("/link-budget", response_model=LinkBudgetResult)
def link_budget_endpoint(payload: LinkBudgetRequest) -> LinkBudgetResult:
    """Free-space loss, received level, clear-sky margin and first Fresnel radius."""
    return compute_link_budget(payload)
