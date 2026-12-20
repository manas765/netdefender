"""Simulated enforcement adapter. Accepts only enumerated Rule records, validates them, and keeps the
pre-action state needed to roll back. It never builds shell or firewall strings."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from core.schemas import ActionType, Rule
from defence.safe_mode import SafeMode
from defence.validator import ENFORCING, RuleValidator


class RuleSink(Protocol):
    """Implemented by A's TrafficSource: removes matching flows so verification measures a real effect."""

    def apply_rule(self, rule: Rule) -> None: ...
    def remove_rule(self, rule_id: str) -> None: ...


class EnforcementError(Exception):
    pass


@dataclass(frozen=True)
class AppliedRule:
    rule: Rule
    prior_rule_ids: tuple[str, ...]  # pre-action state: rules active before this one


class SimulatedEnforcement:
    def __init__(self, sink: RuleSink, validator: RuleValidator, safe_mode: SafeMode):
        self._sink = sink
        self._validator = validator
        self._safe = safe_mode
        self._applied: dict[str, AppliedRule] = {}

    @property
    def active_rules(self) -> list[Rule]:
        return [a.rule for a in self._applied.values()]

    def apply(self, rule: Rule, approved_incidents: set[str]) -> AppliedRule:
        if self._safe.active and rule.action in ENFORCING:
            raise EnforcementError("safe mode: Monitor-only")
        reasons = self._validator.validate(rule, self.active_rules, approved_incidents)
        if reasons:
            self._safe.record_failure("; ".join(reasons))
            raise EnforcementError("; ".join(reasons))
        record = AppliedRule(rule, tuple(self._applied))
        if rule.action is not ActionType.MONITOR:
            try:
                self._sink.apply_rule(rule)
            except Exception as exc:  # an invariant error in the backend
                self._safe.trip(f"invariant error applying {rule.id}: {exc}")
                raise EnforcementError(f"backend error: {exc}") from exc
        self._applied[rule.id] = record
        self._safe.record_ok()
        return record

    def rollback(self, rule_id: str) -> AppliedRule:
        record = self._applied.get(rule_id)
        if record is None:
            raise EnforcementError("rollback only for rules this system applied")
        if record.rule.action is not ActionType.MONITOR:
            try:
                self._sink.remove_rule(rule_id)
            except Exception as exc:
                self._safe.trip(f"invariant error rolling back {rule_id}: {exc}")
                raise EnforcementError(f"backend error: {exc}") from exc
        del self._applied[rule_id]
        return record