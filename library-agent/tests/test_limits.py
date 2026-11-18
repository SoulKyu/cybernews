from library_agent.limits import LoginLimiter, RateLimiter


def test_rate_limiter():
    rl = RateLimiter(cooldown_s=3.0, per_minute=2)
    assert rl.allow('u1', 1000.0)
    assert not rl.allow('u1', 1001.0)  # cooldown
    assert rl.allow('u2', 1001.0)
    assert not rl.allow('u3', 1002.0)  # plafond global atteint
    assert not rl.allow('u1', 1004.0)  # cooldown écoulé mais plafond global toujours atteint
    assert rl.allow('u1', 1061.0)  # fenêtre 60 s passée


def test_login_limiter_blocks_after_max_failures():
    ll = LoginLimiter(max_failures=3, window_s=900)
    for t in (0.0, 1.0):
        ll.fail('marie', t)
    assert not ll.blocked('marie', 2.0)  # 2 échecs : encore permis
    ll.fail('marie', 2.0)
    assert ll.blocked('marie', 3.0)
    assert not ll.blocked('paul', 3.0)  # les clés sont indépendantes


def test_login_limiter_window_slides():
    ll = LoginLimiter(max_failures=2, window_s=900)
    ll.fail('ip', 0.0)
    ll.fail('ip', 600.0)
    assert ll.blocked('ip', 899.0)
    assert not ll.blocked('ip', 901.0)  # le 1er échec est sorti de la fenêtre
    assert not ll.blocked('ip', 1501.0)
    assert 'ip' not in ll._failures  # plus rien de récent : la clé est oubliée


def test_login_limiter_reset():
    ll = LoginLimiter(max_failures=1, window_s=900)
    ll.fail('marie', 0.0)
    assert ll.blocked('marie', 1.0)
    ll.reset('marie')
    assert not ll.blocked('marie', 1.0)
    ll.reset('inconnu')  # ne lève pas


def test_login_limiter_memory_bound():
    ll = LoginLimiter(max_failures=5, window_s=10)
    for i in range(10_001):
        ll.fail(f'k{i}', 0.0)
    ll.fail('recent', 100.0)  # déclenche le ménage : toutes les anciennes clés sont hors fenêtre
    assert list(ll._failures) == ['recent']
