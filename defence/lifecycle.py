"""Approval state machine: RECOMMENDED -> SIMULATED -> APPROVED -> APPLIED -> VERIFYING -> outcome."""
from __future__ import annotations

from dataclasses import dataclass

from core.schemas import Decision, DecisionState

S = DecisionState

TRANSITIONS: dict[DecisionState, frozenset[DecisionState]] = {
    S.RECOMMENDED: frozenset({S.SIMULATED}),
    S.SIMULATED: frozenset({S.APPROVED}),
    S.APPROVED: frozenset({S.APPLIED}),
    S.APPLIED: frozenset({S.VERIFYING, S.ROLLED_BACK}),
    S.VERIFYING: frozenset({S.SUCCESS, S.PARTIAL, S.FAILED}),
    S.FAILED: frozenset({S.ROLLED_BACK}),
    S.PARTIAL: frozenset({S.ROLLED_BACK}),
    S.SUCCESS: frozenset({S.ROLLED_BACK}),
    S.ROLLED_BACK: frozenset(),
}
AUTO_APPROVE_EDGE = (S.RECOMMENDED, S.APPROVED)  # experiments only


class IllegalTransition(Exception):
    pass


@dataclass(frozen=True)
class TransitionEvent:
    decision_id: str
    from_state: DecisionState
    to_state: DecisionState
    actor: str
    idempotency_key: str | None


class DecisionLifecycle:
    def __init__(self, decision: Decision, auto_approve: bool = False):
        self._decision = decision
        self._auto_approve = auto_approve
        self.state = decision.state
        self.history: list[TransitionEvent] = []
        self._by_key: dict[str, TransitionEvent] = {}

    @property
    def decision(self) -> Decision:
        return self._decision.model_copy(update={"state": self.state})

    def transition(self, to: DecisionState, actor: str, key: str | None = None) -> TransitionEvent:
        if key is not None and key in self._by_key:
            done = self._by_key[key]
            if done.to_state is not to:
                raise IllegalTransition(f"idempotency key {key!r} already used for {done.to_state.value}")
            return done  # replay of the same request: no second effect
        allowed = TRANSITIONS[self.state]
        if to not in allowed and not (self._auto_approve and (self.state, to) == AUTO_APPROVE_EDGE):
            raise IllegalTransition(f"{self.state.value} -> {to.value} is not allowed")
        event = TransitionEvent(self._decision.id, self.state, to, actor, key)
        self.state = to
        self.history.append(event)
        if key is not None:
            self._by_key[key] = event
        return event

    def simulate(self, actor: str) -> TransitionEvent:
        return self.transition(S.SIMULATED, actor)

    def approve(self, actor: str, key: str) -> TransitionEvent:
        return self.transition(S.APPROVED, actor, key)

    def rollback(self, actor: str, key: str) -> TransitionEvent:
        return self.transition(S.ROLLED_BACK, actor, key)