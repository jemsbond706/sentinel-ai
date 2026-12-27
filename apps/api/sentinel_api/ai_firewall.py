"""The AI Firewall in front of every model call.

`guard(provider, ...)` gives back something that is used like the provider itself. What goes to the model and what comes
back is checked under the policy of the organization (ai_defense.py), so the policy holds for the assistant, the knowledge
center, briefs, file reviews and plans alike, not only for texts somebody pastes into the check form.

- monitor, alert: everything passes, a finding is recorded.
- redact: secrets and personal data are masked; an attack on the instructions cannot be masked and is refused.
- block, require_approval: refused. Nobody waits behind a running request, so there is no approval of a single call.

A refusal is a `ProviderError`, which every caller already answers with its rule-based result: monitoring, SIEM and
incidents never depend on the model. The texts are not stored, only a masked excerpt and a hash.
"""

from __future__ import annotations

from dataclasses import replace

from sentinel_ai_gateway import ChatMessage, ChatResult, EmbedResult, ProviderError

from . import ai_guard, dlp
from .activity import write_event
from .storage import connect_postgres


class Guarded:
    def __init__(self, provider, org_id, actor_id, username: str = "system"):
        self._provider = provider
        self.org_id, self.actor_id, self.username = org_id, actor_id, username

    @property
    def name(self) -> str:
        return self._provider.name

    def _policy(self) -> dict:
        from .ai_defense import policy_of

        with connect_postgres() as connection:
            return policy_of(connection, self.org_id)

    def _pass(self, text: str, direction: ai_guard.Direction, policy: dict) -> str:
        findings = ai_guard.inspect(text, direction)
        verdict = ai_guard.decide(text, findings, policy["mode"], policy["min_severity"])  # fmt: skip
        lowest = ai_guard.SEVERITIES.index(policy["min_severity"])
        if any(ai_guard.SEVERITIES.index(f.severity) >= lowest for f in findings):
            self._record(text, direction, findings, verdict, policy["mode"])
        if verdict.action in ("blocked", "held"):
            raise ProviderError(verdict.action, f"AI Firewall: {findings[0].category}")
        return verdict.output if verdict.action == "redacted" else text

    def _record(self, text, direction, findings, verdict, mode) -> None:
        from .ai_defense import LEVEL, TITLES, store_event

        with connect_postgres() as connection:
            # The same text again within the hour (a retry, a refreshed page) is the same event.
            if connection.execute(
                """SELECT 1 FROM ai_events WHERE org_id = %s AND content_sha256 = %s AND action = %s
                   AND created_at > now() - interval '1 hour'""",
                (self.org_id, ai_guard.digest(text), verdict.action),
            ).fetchone():
                return
            event_id = store_event(connection, self.org_id, self.actor_id, text, direction, findings, verdict)  # fmt: skip
        write_event(
            self.org_id,
            "ai",
            f"ai_firewall.{verdict.action}",
            f"AI Firewall {verdict.action}: {TITLES[findings[0].category]} ({verdict.severity})",
            level=LEVEL[verdict.severity or "low"],
            actor=self.username,
            details={"event": str(event_id), "direction": direction, "mode": mode},
        )

    def chat(self, model: str, messages: list[ChatMessage], **options) -> ChatResult:
        policy = self._policy()
        # The system message is Nazar's own text; everything else holds words of people, documents or devices.
        sent = [
            m
            if m.role == "system"
            else ChatMessage(
                m.role, self._pass(m.content, "prompt", policy)
            )  # fmt: skip
            for m in messages
        ]
        result = self._provider.chat(model, sent, **options)
        return replace(result, text=self._pass(result.text, "response", policy))

    def embed(self, model: str, texts: list[str]) -> EmbedResult:
        """A vector gives no instructions a model could follow, so here only data is masked."""
        policy = self._policy()
        if policy["mode"] not in ("monitor", "alert"):
            texts = [dlp.redact(text)[0] for text in texts]
        return self._provider.embed(model, texts)


def guard(provider, org_id, actor_id, username: str = "system") -> Guarded | None:
    return None if provider is None else Guarded(provider, org_id, actor_id, username)
