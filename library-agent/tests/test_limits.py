from library_agent.limits import RateLimiter


def test_rate_limiter():
    rl = RateLimiter(cooldown_s=3.0, per_minute=2)
    assert rl.allow('u1', 1000.0)
    assert not rl.allow('u1', 1001.0)  # cooldown
    assert rl.allow('u2', 1001.0)
    assert not rl.allow('u3', 1002.0)  # plafond global atteint
    assert not rl.allow('u1', 1004.0)  # cooldown écoulé mais plafond global toujours atteint
    assert rl.allow('u1', 1061.0)  # fenêtre 60 s passée
