"""Limiteurs en mémoire (1 replica) : débit des messages, et échecs de connexion."""


class RateLimiter:
    """Cooldown par utilisateur + plafond global par minute, en mémoire (1 replica)."""

    def __init__(self, cooldown_s: float, per_minute: int) -> None:
        self.cooldown_s = cooldown_s
        self.per_minute = per_minute
        self._last: dict[str, float] = {}
        self._global: list[float] = []

    def allow(self, sender_id: str, now: float) -> bool:
        self._global = [t for t in self._global if now - t < 60]
        if len(self._global) >= self.per_minute:
            return False
        last = self._last.get(sender_id)
        if last is not None and now - last < self.cooldown_s:
            return False
        if len(self._last) > 1000:
            self._last = {u: t for u, t in self._last.items() if now - t < 3600}
        self._last[sender_id] = now
        self._global.append(now)
        return True


class LoginLimiter:
    """Bloque une clé (IP ou identifiant) après max_failures échecs dans une fenêtre glissante."""

    def __init__(self, max_failures: int, window_s: float) -> None:
        self.max_failures = max_failures
        self.window_s = window_s
        self._failures: dict[str, list[float]] = {}

    def blocked(self, key: str, now: float) -> bool:
        recent = [t for t in self._failures.get(key, []) if now - t < self.window_s]
        if recent:
            self._failures[key] = recent
        else:
            self._failures.pop(key, None)
        return len(recent) >= self.max_failures

    def fail(self, key: str, now: float) -> None:
        if len(self._failures) > 10_000:  # borne mémoire : on oublie les clés dont la fenêtre est passée
            self._failures = {k: v for k, v in self._failures.items() if now - v[-1] < self.window_s}
        self._failures.setdefault(key, []).append(now)

    def reset(self, key: str) -> None:
        self._failures.pop(key, None)
