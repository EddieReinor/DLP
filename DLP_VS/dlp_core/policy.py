import logging
from typing import Optional


class Policy:
    DEFAULT_RULES = {
        "CREDIT_CARD": 0,
        "US_SSN": 0,
        "US_BANK_NUMBER": 0,
        "EMAIL_ADDRESS": 10,
        "PHONE_NUMBER": 20,
    }
    VALID_ACTIONS = {"mask", "block"}

    def __init__(self, rules: dict | None = None, actions: dict | None = None) -> None:
        self.rules = dict(rules or self.DEFAULT_RULES)
        self.actions = self._normalize_actions(actions)
        self.logger = logging.getLogger("Policy")

    def evaluate(self, violations: list, file_path: str = "") -> dict:
        if not violations:
            return {
                "action": "allow",
                "mask": False,
                "reason": "No violations found",
            }

        counts: dict[str, int] = {}
        for violation in violations:
            entity = violation["type"]
            counts[entity] = counts.get(entity, 0) + 1

        blocked_entities = []
        masked_entities = []
        for entity, found in counts.items():
            if entity not in self.rules:
                continue
            configured_action = self.get_action(entity)
            max_allowed = self.rules.get(entity, 0)
            effective_allowed = 0 if configured_action == "block" else max_allowed
            if found > effective_allowed:
                detail = {
                    "entity": entity,
                    "found": found,
                    "allowed": effective_allowed,
                    "excess": found - effective_allowed,
                    "configured_action": configured_action,
                }
                if configured_action == "block":
                    blocked_entities.append(detail)
                else:
                    masked_entities.append(detail)

        if blocked_entities:
            self.logger.warning("BLOCK decision for %s: %s", file_path, blocked_entities)
            return {
                "action": "block",
                "mask": True,
                "reason": f"Critical entities exceed limits: {blocked_entities}",
                "details": blocked_entities,
                "severity": "CRITICAL",
            }

        self.logger.info("MASK decision for %s: found %s violations", file_path, len(violations))
        decision = {
            "action": "mask",
            "mask": True,
            "reason": f"Found {len(violations)} non-critical violations",
            "counts": counts,
            "severity": "WARNING",
        }
        if masked_entities:
            decision["details"] = masked_entities
        return decision

    def add_rule(self, entity_type: str, max_allowed: int, action: str = "block") -> None:
        self.rules[entity_type] = max_allowed
        self.actions[entity_type] = self._normalize_action(action)
        self.logger.info(
            "Rule added/updated: %s -> %s, action=%s",
            entity_type,
            max_allowed,
            self.actions[entity_type],
        )

    def remove_rule(self, entity_type: str) -> None:
        if entity_type in self.rules:
            del self.rules[entity_type]
            self.actions.pop(entity_type, None)
            self.logger.info("Rule removed: %s", entity_type)

    def get_rule(self, entity_type: str) -> Optional[int]:
        return self.rules.get(entity_type)

    def get_action(self, entity_type: str) -> str:
        return self.actions.get(entity_type, "mask")

    def set_action(self, entity_type: str, action: str) -> None:
        self.actions[entity_type] = self._normalize_action(action)
        self.logger.info("Rule action updated: %s -> %s", entity_type, self.actions[entity_type])

    def export_rules(self) -> dict:
        return self.rules.copy()

    def export_actions(self) -> dict:
        return {entity: self.get_action(entity) for entity in self.rules}

    def import_rules(self, rules: dict) -> None:
        self.rules.update(rules)
        self.actions = self._normalize_actions(self.actions)
        self.logger.info("Imported %s rules", len(rules))

    def import_actions(self, actions: dict) -> None:
        self.actions = self._normalize_actions(actions)
        self.logger.info("Imported %s policy actions", len(actions))

    def _normalize_actions(self, actions: dict | None) -> dict:
        normalized = {}
        for entity in self.rules:
            normalized[entity] = self._normalize_action((actions or {}).get(entity, "block"))
        return normalized

    def _normalize_action(self, action: str) -> str:
        value = (action or "block").strip().lower()
        if value not in self.VALID_ACTIONS:
            return "block"
        return value
