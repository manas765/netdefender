"""Rule validator (FR8): rejects conflicting rules, rules on protected nodes, and rules not derived
from an approved incident. Pure; it never changes state."""
from __future__ import annotations

from collections.abc import Collection, Sequence

from core.schemas import ActionType, Rule

ENFORCING = frozenset({ActionType.RESTRICT, ActionType.ISOLATE})


class RuleValidator:
    def __init__(self, protected_nodes: Collection[str]):
        self._protected = frozenset(protected_nodes)

    def check_action(self, action: ActionType, target: str, active_rules: Sequence[Rule]) -> str | None:
        """Used by the selector (before a rule exists) and again by validate()."""
        if action not in ENFORCING:
            return None
        if target in self._protected:
            return "target is a protected node"
        for r in active_rules:
            if r.target_device == target and r.action in ENFORCING:
                return f"conflicts with active rule {r.id}"
        return None

    def validate(self, rule: Rule, active_rules: Sequence[Rule], approved_incidents: Collection[str]) -> list[str]:
        reasons: list[str] = []
        if rule.incident_id not in approved_incidents:
            reasons.append("not derived from an approved incident")
        if any(r.id == rule.id for r in active_rules):
            reasons.append("rule id already active")
        why = self.check_action(rule.action, rule.target_device, active_rules)
        if why:
            reasons.append(why)
        params = (rule.dst_device, rule.proto, rule.dport, rule.rate_limit_pps)
        if rule.action is ActionType.RESTRICT and all(p is None for p in (rule.dst_device, rule.dport, rule.rate_limit_pps)):
            reasons.append("restrict rule needs a limit or a match")
        if rule.action is ActionType.ISOLATE and any(p is not None for p in params):
            reasons.append("isolate rule takes no parameters")
        return reasons