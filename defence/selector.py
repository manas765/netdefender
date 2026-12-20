"""Defence selector (FR6): least-disruptive feasible action. Pure function of its inputs."""
from __future__ import annotations

from collections.abc import Callable, Collection

from pydantic import BaseModel, ConfigDict, Field

from core.schemas import (
    ActionCandidate,
    ActionType,
    Decision,
    DecisionState,
    Incident,
    Severity,
)
from impact.engine import ImpactResult

Validator = Callable[[ActionType], str | None]  # returns a rejection reason, or None if the action is fine


class ProfileConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    rr: float = Field(ge=0, le=1)
    provenance: str


class SelectorConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    a_min: float = Field(ge=0, le=100)
    r_target: float = Field(ge=0, le=100)
    eps: float = Field(gt=0)
    profiles: dict[ActionType, ProfileConfig]


class ActionOption(BaseModel):
    """What the selector needs per action: the impact result and predicted availability of protected services."""
    model_config = ConfigDict(frozen=True)

    impact: ImpactResult
    predicted_availability: float = Field(ge=0, le=100)


def select(
    incident: Incident,
    options: dict[ActionType, ActionOption],
    allowed: Collection[ActionType],
    cfg: SelectorConfig,
    *,
    critical_services: Collection[str] = (),
    authorised_services: Collection[str] = (),
    validator: Validator | None = None,
) -> Decision:
    risk = incident.risk.score
    blocked_services = set(critical_services) - set(authorised_services)

    rows: dict[ActionType, ActionCandidate] = {}
    kept: list[ActionType] = []
    for action in ActionType:
        opt = options[action]
        rr = cfg.profiles[action].rr
        residual = risk * (1 - rr)
        reason = _constraint_reason(action, opt, allowed, blocked_services, validator, cfg)
        feasible = False
        if reason is None:
            kept.append(action)
            feasible = residual <= cfg.r_target
            if not feasible:
                reason = "residual risk above target"
        rows[action] = ActionCandidate(
            action=action, rr=rr, disruption=opt.impact.disruption, residual_risk=residual,
            affected_services=opt.impact.affected_services,
            alt_path_available=opt.impact.alt_path_available,
            feasible=feasible, rejected_reason=reason,
        )

    feasible_sorted = sorted(
        (a for a in kept if rows[a].feasible),
        key=lambda a: (rows[a].disruption, -rows[a].rr / max(rows[a].disruption, cfg.eps), -rows[a].rr),
    )
    rest_sorted = sorted((a for a in kept if not rows[a].feasible), key=lambda a: -rows[a].rr)
    ranked = feasible_sorted + rest_sorted

    manual = False
    chosen: ActionType | None = None
    if ranked:
        if incident.risk.severity is Severity.LOW and ActionType.MONITOR in kept:
            chosen = ActionType.MONITOR
        else:
            chosen = ranked[0]
            manual = not feasible_sorted
    else:
        manual = True
    alternative = next((a for a in ranked if a != chosen), None)

    return Decision(
        id=f"dec-{incident.id}", incident_id=incident.id,
        candidates=[rows[a] for a in ActionType],
        chosen=chosen, alternative=alternative,
        explanation=_explain(chosen, rows, manual),
        manual_review=manual, state=DecisionState.RECOMMENDED,
    )


def _constraint_reason(
    action: ActionType,
    opt: ActionOption,
    allowed: Collection[ActionType],
    blocked_services: set[str],
    validator: Validator | None,
    cfg: SelectorConfig,
) -> str | None:
    if action not in allowed:
        return "not allowed for this anomaly layer"
    if validator is not None:
        why = validator(action)
        if why:
            return f"rule validator: {why}"
    touched = sorted(set(opt.impact.affected_services) & blocked_services)
    if touched:
        return "touches critical service without authorisation: " + ", ".join(touched)
    if opt.predicted_availability < cfg.a_min:
        return "predicted availability below minimum"
    return None


def _explain(chosen: ActionType | None, rows: dict[ActionType, ActionCandidate], manual: bool) -> str:
    if chosen is None:
        return "No allowed action passed the constraints. Manual review required."
    c = rows[chosen]
    parts = [
        f"{chosen.value} proposed: residual risk {c.residual_risk:.1f}, disruption {c.disruption:.1f}.",
    ]
    for a in ActionType:
        r = rows[a]
        if a != chosen and r.rr > c.rr:
            why = r.rejected_reason or f"higher disruption ({r.disruption:.1f})"
            parts.append(f"{a.value} not chosen: {why}.")
    svc = ", ".join(c.affected_services) if c.affected_services else "none"
    parts.append(f"Affected services: {svc}.")
    if manual:
        parts.append("No action meets the residual-risk target. Strongest allowed action proposed; manual review required.")
    return " ".join(parts)