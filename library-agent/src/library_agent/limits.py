"""Limiteur en mémoire (1 replica) : débit des messages."""


class RateLimiter:
    """Cooldown par utilisateur + plafond global par minute, en mémoire (1 replica).

    Dupliqué à l'identique dans agent/src/cybernews_agent/delivery/limits.py (déployable séparé) :
    tout correctif de cooldown/plafond doit être porté dans les deux fichiers.
    """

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

    def cooldown_left(self, user_id: str, now: float) -> float:
        """Secondes restantes de cooldown pour cet utilisateur (0 si aucune ; n'enregistre rien)."""
        last = self._last.get(user_id)
        return max(0.0, self.cooldown_s - (now - last)) if last is not None else 0.0
