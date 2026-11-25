import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import discord
import pytest

from cybernews_agent.delivery import bot as B
from cybernews_agent.delivery.bot import CmdContext, handle, reset_rate_limit
from cybernews_agent.config import Settings
from cybernews_agent.store import Store

FEEDS = Path(__file__).parents[1] / 'feeds.yaml'
GUILD, ADMIN_CHANNEL = '42', '100'


@pytest.fixture(autouse=True)
def _fresh_limiter():
    reset_rate_limit()
    yield
    reset_rate_limit()


@pytest.fixture
def store(tmp_path):
    st = Store(tmp_path / 'state.db')
    yield st
    st.close()


@pytest.fixture
def settings():
    return Settings(
        discord_bot_token='super-secret-token',
        discord_guild_id=GUILD,
        discord_admin_channel_ids=ADMIN_CHANNEL,
        discord_webhook_url='https://discord.com/api/webhooks/1/abc',
        feeds_config=FEEDS,
    )


def ctx(**kw) -> CmdContext:
    base = dict(
        command='stats', options={}, interaction_id='i-1', guild_id=GUILD,
        channel_id=ADMIN_CHANNEL, user_id='u-1', is_manager=True,
    )
    base.update(kw)
    return CmdContext(**base)


async def test_dm_is_ignored_but_audited(store, settings):
    reply = await handle(ctx(guild_id=None, command='feed pause', options={'name': 'cert-fr', 'duration': '1h'}), settings, store)
    assert reply.content == '' and reply.status == 'denied'
    assert store.bot_command('i-1')['status'] == 'denied'
    assert store.feed_state('cert-fr') is None  # aucune écriture


async def test_foreign_guild_denied(store, settings):
    reply = await handle(ctx(guild_id='999'), settings, store)
    assert reply.content == '' and reply.status == 'denied'


async def test_mutation_from_non_admin_channel_denied(store, settings):
    reply = await handle(
        ctx(command='feed pause', options={'name': 'cert-fr', 'duration': '1h'}, channel_id='555'), settings, store
    )
    assert reply.status == 'denied'
    assert store.feed_state('cert-fr') is None


async def test_open_admin_channel_lets_its_members_write_without_manage_guild(store, settings):
    settings.discord_admin_channel_open = True
    opts = {'name': 'cert-fr', 'duration': '1h'}
    assert (await handle(ctx(command='feed pause', options=opts, is_manager=False), settings, store)).status == 'ok'
    B.reset_rate_limit()   # le salon reste la porte : ailleurs, refusé même pour qui gère le serveur
    assert (await handle(ctx(command='feed pause', options=opts, channel_id='555', interaction_id='o-2'), settings, store)).status == 'denied'


async def test_mutation_without_manage_guild_denied(store, settings):
    reply = await handle(
        ctx(command='feed pause', options={'name': 'cert-fr', 'duration': '1h'}, is_manager=False), settings, store
    )
    assert reply.status == 'denied'
    assert store.feed_state('cert-fr') is None


async def test_empty_admin_allowlist_disables_writes(store, settings):
    settings.discord_admin_channel_ids = []
    reply = await handle(
        ctx(command='feed pause', options={'name': 'cert-fr', 'duration': '1h'}), settings, store
    )
    assert reply.status == 'denied' and 'désactivées' in reply.content
    assert store.feed_state('cert-fr') is None


async def test_read_only_command_needs_no_admin_channel(store, settings):
    settings.discord_admin_channel_ids = []
    reply = await handle(ctx(command='stats', channel_id='555'), settings, store)
    assert reply.status == 'ok'


async def test_duplicate_interaction_id_is_idempotent(store, settings):
    first = await handle(ctx(interaction_id='dup'), settings, store)
    second = await handle(ctx(interaction_id='dup'), settings, store)
    assert first.status == 'ok'
    assert second.status == 'duplicate'
    rows = store.bot_commands_count()
    assert rows == 1


async def test_stats_shows_runs_and_no_secrets(store, settings):
    store.record_run(datetime.now(UTC), ok=True, error=None, tokens=1200)
    store.record_run(datetime.now(UTC), ok=False, error='boom', tokens=300)
    reply = await handle(ctx(command='stats'), settings, store)
    assert '1 ok' in reply.content and '1 erreur' in reply.content
    assert '1500' in reply.content
    assert 'super-secret-token' not in reply.content
    assert 'webhooks' not in reply.content  # jamais d'URL de webhook
    assert 'Whitelist techno : 0 entrée(s)' in reply.content  # table présente mais vide ≠ non activée


async def test_stats_reports_feed_health(store, settings):
    store.feed_state_update('cert-fr', last_success=datetime.now(UTC).isoformat(), consecutive_failures=0)
    reply = await handle(ctx(command='stats'), settings, store)
    assert 'cert-fr' in reply.content and 'ok (dernier fetch' in reply.content


async def test_cve_known(store, settings):
    store.kev_set({'CVE-2026-1234': {'dateAdded': '2026-11-01', 'knownRansomwareCampaignUse': 'Known'}})
    store.epss_set('CVE-2026-1234', 0.42)
    report_id = store.save_report('cert-fr', '2026-11-05', Path('a.md'), Path('a.json'), reviews=[])
    store.save_report_items(report_id, [
        {'kind': 'vuln', 'key': 'cve:CVE-2026-1234', 'title': 'CVE-2026-1234', 'severity': 'critical',
         'exploited_in_wild': True},
    ])
    reply = await handle(ctx(command='cve', options={'id': 'cve-2026-1234'}), settings, store)
    assert reply.status == 'ok'
    assert 'CVE-2026-1234' in reply.content
    assert 'KEV : oui' in reply.content and 'rançongiciel' in reply.content
    assert 'EPSS : 42.0%' in reply.content
    assert 'cert-fr' in reply.content and 'ITW' in reply.content
    assert 'il y a' in reply.content  # âge des données affiché


async def test_cve_unknown(store, settings):
    reply = await handle(ctx(command='cve', options={'id': 'CVE-2020-0001'}), settings, store)
    assert 'KEV : non listée' in reply.content
    assert 'Aucun rapport passé' in reply.content


async def test_cve_rejects_garbage(store, settings):
    reply = await handle(ctx(command='cve', options={'id': 'rm -rf /**'}), settings, store)
    assert reply.status == 'bad_request'


async def test_feed_list(store, settings):
    store.feed_pause('cert-fr', (datetime.now(UTC) + timedelta(hours=2)).isoformat())
    reply = await handle(ctx(command='feed list'), settings, store)
    assert 'cert-fr' in reply.content and 'en pause' in reply.content
    assert 'hackernews' in reply.content


async def test_feed_pause_then_resume(store, settings):
    paused = await handle(ctx(command='feed pause', options={'name': 'cert-fr', 'duration': '2h'}), settings, store)
    assert paused.status == 'ok'
    assert store.feed_state('cert-fr')['paused_until'] is not None
    assert store.feed_state('cert-fr')['disabled_until'] is None  # distinct du backoff

    resumed = await handle(
        ctx(command='feed resume', options={'name': 'cert-fr'}, interaction_id='i-2', user_id='u-2'), settings, store
    )
    assert resumed.status == 'ok'
    assert store.feed_state('cert-fr')['paused_until'] is None  # sentinelle contournée par feed_resume


async def test_feed_pause_requires_duration(store, settings):
    reply = await handle(ctx(command='feed pause', options={'name': 'cert-fr', 'duration': ''}), settings, store)
    assert reply.status == 'bad_request'
    assert store.feed_state('cert-fr') is None


async def test_feed_pause_unknown_feed_is_escaped(store, settings):
    reply = await handle(
        ctx(command='feed pause', options={'name': 'evil**name**', 'duration': '1h'}), settings, store
    )
    assert reply.status == 'bad_request'
    assert '\\*\\*name\\*\\*' in reply.content  # md_escape sur l'entrée utilisateur


async def test_rate_limit_cooldown(store, settings):
    first = await handle(ctx(interaction_id='r1'), settings, store)
    second = await handle(ctx(interaction_id='r2'), settings, store)
    assert first.status == 'ok'
    assert second.status == 'rate_limited'


async def test_rate_limit_global_per_minute(store, settings):
    settings.bot_command_cooldown_s = 0
    settings.bot_max_commands_per_min = 3
    statuses = [
        (await handle(ctx(interaction_id=f'g{i}', user_id=f'u{i}'), settings, store)).status for i in range(5)
    ]
    assert statuses == ['ok', 'ok', 'ok', 'rate_limited', 'rate_limited']


async def test_watch_list_without_table(store, settings):
    store._db.execute('DROP TABLE IF EXISTS tech_whitelist')  # simule un schéma sans la table
    store._db.commit()
    reply = await handle(ctx(command='whitelist list'), settings, store)
    assert 'non activée' in reply.content


async def test_watch_list_reads_whitelist_when_present(store, settings):
    store._db.execute(
        'CREATE TABLE IF NOT EXISTS tech_whitelist (id INTEGER PRIMARY KEY, pattern TEXT, norm TEXT, kind TEXT, hits INTEGER)'
    )
    store._db.execute("INSERT INTO tech_whitelist (pattern, norm, kind, hits, added_by, added_at) VALUES ('kubernetes', 'kubernetes', 'term', 3, 'u', '2026-11-06')")
    store._db.commit()
    reply = await handle(ctx(command='whitelist list'), settings, store)
    assert 'kubernetes' in reply.content and '3 hit' in reply.content


async def test_unknown_command(store, settings):
    reply = await handle(ctx(command='nope'), settings, store)
    assert reply.status == 'unknown'


async def test_audit_row_has_options_and_status(store, settings):
    await handle(ctx(command='feed pause', options={'name': 'cert-fr', 'duration': '1h'}), settings, store)
    row = store._db.execute(
        'SELECT command, options, guild_id, channel_id, user_id, status FROM bot_commands'
    ).fetchone()
    assert row[0] == 'feed pause'
    assert json.loads(row[1]) == {'name': 'cert-fr', 'duration': '1h'}
    assert (row[2], row[3], row[4], row[5]) == (GUILD, ADMIN_CHANNEL, 'u-1', 'ok')


async def test_handler_never_raises_on_broken_store(store, settings, monkeypatch):
    def boom(*_a, **_kw):
        raise RuntimeError('db gone')

    monkeypatch.setattr(store, 'runs_summary', boom)
    reply = await handle(ctx(), settings, store)
    assert reply.status == 'error'
    assert 'db gone' not in reply.content  # pas de détail interne dans la réponse


# --- client discord.py (aucun socket) ---


async def test_commands_registered(store, settings):
    client = B.Bot(settings, store)
    payload = {c.name: c.to_dict(client.tree) for c in client.tree.get_commands()}
    assert set(payload) == {'stats', 'cve', 'feed', 'whitelist', 'arch', 'why', 'analyse'}
    assert payload['stats']['default_member_permissions'] is None
    subs = {o['name'] for o in payload['feed']['options']}
    assert subs == {'list', 'pause', 'resume', 'add', 'remove'}
    # toute sous-commande mutante (salon admin) doit être couverte par MUTATING, et réciproquement
    registered = {f"{c['name']} {o['name']}" for c in payload.values() if c.get('options')
                  for o in c['options']}
    admin_subs = {f"{c['name']} {o['name']}" for c in payload.values() if c.get('options')
                  for o in c['options'] if 'salon admin' in (o.get('description') or '')}
    assert admin_subs <= B.MUTATING, f"sous-commandes admin hors MUTATING: {admin_subs - B.MUTATING}"
    assert B.MUTATING <= registered, f"entrées MUTATING sans sous-commande enregistrée: {B.MUTATING - registered}"


async def test_on_ready_syncs_guild_scoped_only(store, settings, monkeypatch):
    client = B.Bot(settings, store)
    calls = []

    async def fake_sync(**kwargs):
        calls.append(kwargs)
        return []

    monkeypatch.setattr(client.tree, 'sync', fake_sync)
    await client.on_ready()
    await client.on_ready()  # reconnect : pas de re-sync inutile
    assert len(calls) == 1
    assert calls[0] == {'guild': client.guild}
    assert client.guild.id == int(GUILD)


async def test_unregister_pushes_empty_guild_list(store, settings, monkeypatch):
    recorded = {}

    class RecordingBot(B.Bot):
        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            recorded['client'] = self

        async def login(self, token):
            recorded['token'] = token

        async def close(self):
            pass

    async def fake_sync(**kwargs):
        recorded['sync'] = kwargs
        recorded['payload'] = [
            c.to_dict(recorded['client'].tree) for c in recorded['client'].tree.get_commands(guild=recorded['client'].guild)
        ]
        return []

    monkeypatch.setattr(B, 'Bot', RecordingBot)
    original_init = RecordingBot.__init__

    def patched_init(self, *a, **kw):
        original_init(self, *a, **kw)
        self.tree.sync = fake_sync

    monkeypatch.setattr(RecordingBot, '__init__', patched_init)
    await B.run_bot(settings, store, unregister=True)
    assert recorded['token'] == settings.discord_bot_token
    assert recorded['sync'] == {'guild': recorded['client'].guild}
    assert recorded['payload'] == []


# --- superviseur (une panne gateway ne doit jamais tuer la veille) ---


async def test_supervisor_restarts_after_crash(monkeypatch, settings):
    import asyncio

    from cybernews_agent import watcher

    calls = []

    async def boom(*_a, **_kw):
        calls.append(1)
        raise RuntimeError('gateway down')

    monkeypatch.setattr(B, 'run_bot', boom)
    monkeypatch.setattr(watcher, 'BOT_RESTART_MIN_S', 0.0)
    task = asyncio.create_task(watcher.bot_supervisor(settings))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert len(calls) >= 2  # redémarré, jamais propagé


async def test_watch_with_max_cycles_does_not_start_the_bot(monkeypatch, settings, tmp_path):
    from cybernews_agent import watcher

    started = []

    async def fake_supervisor(_s):
        started.append(1)

    async def fake_run_once(*_a, **_kw):
        return []

    monkeypatch.setattr(watcher, 'bot_supervisor', fake_supervisor)
    monkeypatch.setattr(watcher, 'run_once', fake_run_once)  # aucun appel réseau
    settings.metrics_enabled = False
    settings.data_dir = tmp_path
    settings.reports_dir = tmp_path / 'reports'
    await watcher.watch(settings, max_cycles=1)  # mode test : pas de bot éternel
    assert started == []


# --- review Opus : H2 (claim-then-execute) ---


async def test_concurrent_retry_executes_command_once(store, settings, monkeypatch):
    """H2 : un retry Discord arrivant pendant une commande lente ne doit pas ré-exécuter la mutation."""
    import asyncio

    calls = []

    async def slow_dispatch(c, st, se):
        calls.append(c.interaction_id)
        await asyncio.sleep(0.05)  # commande lente : le retry arrive pendant l'exécution
        return B.CmdReply('ok')

    monkeypatch.setattr(B, '_dispatch', slow_dispatch)
    c = ctx(command='stats', interaction_id='retry-1')
    first, retry = await asyncio.gather(handle(c, settings, store), handle(c, settings, store))
    assert len(calls) == 1
    assert sorted([first.status, retry.status]) == ['duplicate', 'ok']
    row = store.bot_command('retry-1')
    assert row['status'] == 'ok'  # statut final écrit après exécution, pas 'in_progress'


async def test_dispatch_error_finalizes_audit_row(store, settings, monkeypatch):
    async def boom(c, st, se):
        raise RuntimeError('kaboom')

    monkeypatch.setattr(B, '_dispatch', boom)
    reply = await handle(ctx(command='stats', interaction_id='err-1'), settings, store)
    assert reply.status == 'error' and 'kaboom' not in reply.content  # pas de fuite interne
    row = store.bot_command('err-1')
    assert row['status'] == 'error' and 'kaboom' in row['error']


# --- review Opus : M11 (adaptateur discord.py), M7 (token sans guilde) ---


class _FakeResponse:
    def __init__(self, calls: list) -> None:
        self.calls = calls

    async def defer(self, **kw) -> None:
        self.calls.append(('defer', kw))

    async def send_message(self, content, **kw) -> None:
        self.calls.append(('send_message', content, kw))


class _FakeFollowup:
    def __init__(self, calls: list) -> None:
        self.calls = calls

    async def send(self, content, **kw) -> None:
        self.calls.append(('followup', content, kw))


def _interaction(calls, settings, store, guild_id=GUILD):
    from types import SimpleNamespace

    return SimpleNamespace(
        id=1234, guild_id=guild_id, channel_id=ADMIN_CHANNEL,
        user=SimpleNamespace(id='u-1'), permissions=SimpleNamespace(manage_guild=True),
        client=SimpleNamespace(settings=settings, store=store),
        response=_FakeResponse(calls), followup=_FakeFollowup(calls),
    )


async def test_serve_defers_before_handling_then_follows_up(store, settings, monkeypatch):
    """M11 : le defer part AVANT le handler (qui touche la DB) — sinon la fenêtre de 3 s expire."""
    calls = []

    async def fake_handle(_c, _st, _se):
        calls.append(('handle',))
        return B.CmdReply('pong')

    monkeypatch.setattr(B, 'handle', fake_handle)
    await B._serve(_interaction(calls, settings, store), 'stats')
    assert [c[0] for c in calls] == ['defer', 'handle', 'followup']
    assert calls[0][1]['ephemeral'] is True and calls[0][1]['thinking'] is True
    _, content, kw = calls[2]
    assert content == 'pong' and kw['ephemeral'] is True
    assert kw['allowed_mentions'].everyone is False and kw['allowed_mentions'].roles is False


@pytest.mark.parametrize('guild_id', ['999', None])
async def test_serve_leaves_foreign_guild_and_dm_unacknowledged(store, settings, guild_id):
    """Autre guilde / DM : ni defer ni followup ni audit. Une autre instance peut partager le token et servir
    cette guilde : un defer ici lui prendrait l'interaction, qui resterait sans réponse."""
    calls = []
    await B._serve(_interaction(calls, settings, store, guild_id=guild_id), 'stats')
    assert calls == []
    assert store.bot_commands_count() == 0


async def test_watch_warns_when_token_set_without_guild(monkeypatch, settings, tmp_path, caplog):
    """M7 : token présent mais guilde absente/invalide → le bot ne démarre pas, il faut le dire."""
    import logging

    from cybernews_agent import watcher

    async def fake_run_once(*_a, **_kw):
        return []

    monkeypatch.setattr(watcher, 'run_once', fake_run_once)
    settings.metrics_enabled = False
    settings.data_dir = tmp_path
    settings.reports_dir = tmp_path / 'reports'
    settings.discord_guild_id = 'not-a-number'
    with caplog.at_level(logging.WARNING, logger='cybernews.watcher'):
        await watcher.watch(settings, max_cycles=1)
    assert any('DISCORD_GUILD_ID' in r.getMessage() for r in caplog.records)

    caplog.clear()
    settings.discord_guild_id = GUILD  # guilde valide : plus aucun avertissement
    with caplog.at_level(logging.WARNING, logger='cybernews.watcher'):
        await watcher.watch(settings, max_cycles=1)
    assert not [r for r in caplog.records if 'DISCORD_GUILD_ID' in r.getMessage()]


def _http_error(msg: str) -> Exception:
    import discord
    from types import SimpleNamespace

    return discord.HTTPException(SimpleNamespace(status=400, reason='Bad Request'), msg)


async def test_serve_swallows_double_ack_and_skips_the_handler(store, settings, monkeypatch):
    """S1 : une redélivrance gateway acquitte deux fois — l'erreur ne doit pas remonter à discord.py."""
    calls = []

    async def fake_handle(_c, _st, _se):
        calls.append(('handle',))
        return B.CmdReply('pong')

    monkeypatch.setattr(B, 'handle', fake_handle)
    interaction = _interaction(calls, settings, store)

    async def boom(**_kw):
        raise _http_error('Interaction has already been acknowledged')

    interaction.response.defer = boom
    await B._serve(interaction, 'stats')  # ne doit pas lever
    assert calls == []  # un autre traitement a la main : on ne rejoue pas la commande


async def test_serve_logs_a_failed_followup_instead_of_raising(store, settings, monkeypatch, caplog):
    """S1 : la mutation est déjà committée — un followup en échec se loggue, il ne remonte pas."""
    import logging

    async def fake_handle(_c, _st, _se):
        return B.CmdReply('pong')

    monkeypatch.setattr(B, 'handle', fake_handle)
    calls = []
    interaction = _interaction(calls, settings, store)

    async def boom(_content, **_kw):
        raise _http_error('Unknown Webhook')

    interaction.followup.send = boom
    with caplog.at_level(logging.ERROR, logger='cybernews.bot'):
        await B._serve(interaction, 'stats')
    assert any('followup' in r.getMessage() for r in caplog.records)


async def test_serve_truncates_to_the_discord_content_limit(store, settings, monkeypatch):
    """S2 : /stats ou /feed list sur beaucoup de flux dépasse 2000 unités → 400 non géré."""
    from cybernews_agent.delivery.discord import CONTENT_MAX

    async def fake_handle(_c, _st, _se):
        return B.CmdReply('x' * (CONTENT_MAX + 500))

    monkeypatch.setattr(B, 'handle', fake_handle)
    calls = []
    await B._serve(_interaction(calls, settings, store), 'stats')
    sent = next(c for c in calls if c[0] == 'followup')[1]
    assert len(sent) <= CONTENT_MAX


async def test_denied_command_survives_a_failing_audit_write(store, settings, monkeypatch):
    """M11 (reste) : les chemins deny() écrivent en base hors du try — une base verrouillée
    faisait remonter l'exception alors que l'interaction était déjà deferred."""
    def boom(*_a, **_kw):
        raise RuntimeError('database is locked')

    monkeypatch.setattr(B, '_record', boom)
    reply = await handle(
        ctx(command='feed pause', channel_id='999', options={'name': 'cert-fr', 'duration': '1h'}),
        settings, store,
    )
    assert reply.status == 'denied' and 'Canal non autorisé' in reply.content


def test_commands_are_registered_on_the_guild(store, settings):
    """sync(guild=) n'envoie que les commandes de la guilde : sans copie, Discord reçoit une liste vide."""
    client = B.Bot(settings, store)
    names = {c.name for c in client.tree.get_commands(guild=client.guild)}
    assert names == {'stats', 'cve', 'feed', 'whitelist', 'arch', 'why', 'analyse'}


# --- PR C : /watch add|remove, option public:, /feed list ouvert ---


async def test_whitelist_add_then_remove(store, settings):
    added = await handle(
        ctx(command='whitelist add', options={'pattern': 'Kubernetes', 'kind': 'term', 'aliases': 'k8s, kube'}),
        settings, store,
    )
    assert added.status == 'ok', added.content
    row = store.watchlist_all()[0]
    assert (row['pattern'], row['kind'], row['source'], row['added_by']) == ('Kubernetes', 'term', 'bot', 'discord:u-1')
    assert set(row['aliases']) == {'k8s', 'kube'}

    removed = await handle(
        ctx(command='whitelist remove', options={'pattern': 'kubernetes'}, interaction_id='i-2', user_id='u-2'),
        settings, store,
    )
    assert removed.status == 'ok'
    assert store.watchlist_all() == []


async def test_whitelist_writes_need_admin_channel_and_manage_guild(store, settings):
    opts = {'pattern': 'fortios', 'kind': 'term'}
    wrong_channel = await handle(ctx(command='whitelist add', options=opts, channel_id='999'), settings, store)
    not_manager = await handle(ctx(command='whitelist remove', options=opts, interaction_id='i-2', is_manager=False),
                               settings, store)
    assert wrong_channel.status == not_manager.status == 'denied'
    assert store.watchlist_all() == []


@pytest.mark.parametrize('opts', [
    {'pattern': 'CVE-2026-1234', 'kind': 'term'},   # identifiant, pas une techno
    {'pattern': 'ab', 'kind': 'term'},              # trop court après normalisation
    {'pattern': 'fortios', 'kind': 'regex'},        # pas de regex utilisateur (ReDoS)
    {'pattern': 'x' * 101, 'kind': 'term'},         # borne de taille
    {'pattern': 'fortios', 'aliases': ','.join(f'alias{i}' for i in range(11))},  # 10 alias max
])
async def test_whitelist_add_rejects_bad_input(store, settings, opts):
    reply = await handle(ctx(command='whitelist add', options=opts), settings, store)
    assert reply.status == 'bad_request'
    assert store.watchlist_all() == []


async def test_whitelist_add_duplicate(store, settings):
    first = await handle(ctx(command='whitelist add', options={'pattern': 'fortios'}), settings, store)
    settings.bot_command_cooldown_s = 0
    dup = await handle(ctx(command='whitelist add', options={'pattern': 'FortiOS'}, interaction_id='i-2'), settings, store)
    assert first.status == 'ok'
    assert dup.status == 'bad_request' and 'déjà dans la whitelist' in dup.content
    assert len(store.watchlist_all()) == 1


async def test_whitelist_add_cap(store, settings):
    settings.whitelist_max_entries = 1
    settings.bot_command_cooldown_s = 0
    await handle(ctx(command='whitelist add', options={'pattern': 'fortios'}), settings, store)
    full = await handle(ctx(command='whitelist add', options={'pattern': 'exchange'}, interaction_id='i-2'), settings, store)
    again = await handle(ctx(command='whitelist add', options={'pattern': 'fortios'}, interaction_id='i-3'), settings, store)
    assert full.status == 'bad_request' and 'Whitelist pleine' in full.content
    assert 'déjà dans la whitelist' in again.content  # le doublon est signalé comme tel, même à pleine capacité
    assert len(store.watchlist_all()) == 1


async def test_whitelist_remove_unknown(store, settings):
    reply = await handle(ctx(command='whitelist remove', options={'pattern': 'nope-nope'}), settings, store)
    assert reply.status == 'bad_request'


async def test_serve_public_reply_is_visible_to_the_channel(store, settings, monkeypatch):
    calls = []

    async def fake_handle(_c, _st, _se):
        return B.CmdReply('pong')

    monkeypatch.setattr(B, 'handle', fake_handle)
    await B._serve(_interaction(calls, settings, store), 'cve', {'id': 'CVE-2026-1'}, public=True)
    assert calls[0][1]['ephemeral'] is False  # la visibilité se décide au defer, pas au followup
    assert calls[1][2]['ephemeral'] is False
    assert calls[1][2]['allowed_mentions'].everyone is False


def test_command_surface(store, settings):
    """/feed list ouvert à tous (droits vérifiés par le handler) ; public: seulement en lecture seule."""
    client = B.Bot(settings, store)
    payload = {c.name: c.to_dict(client.tree) for c in client.tree.get_commands()}
    assert payload['feed']['default_member_permissions'] is None
    subs = {o['name']: o for o in payload['whitelist']['options']}
    assert set(subs) == {'list', 'add', 'remove'}

    def has_public(opts):
        return any(o['name'] == 'public' for o in opts or [])

    assert has_public(payload['cve']['options'])
    assert has_public(subs['list'].get('options'))
    assert not has_public(subs['add'].get('options')) and not has_public(subs['remove'].get('options'))


def _real_interaction(permissions: str, user_id: str = '7'):
    """Vrai discord.Interaction construit depuis un payload gateway, avec intents=0 comme en prod."""
    import discord

    client = discord.Client(intents=discord.Intents.none())
    st = client._connection
    st.user = discord.ClientUser(state=st, data={'id': '222', 'username': 'bot', 'discriminator': '0', 'avatar': None})
    return discord.Interaction(state=st, data={
        'id': '111', 'application_id': '222', 'type': 2, 'token': 't', 'version': 1,
        'attachment_size_limit': 8388608, 'guild_id': GUILD, 'channel_id': ADMIN_CHANNEL,
        'locale': 'fr', 'guild_locale': 'fr', 'guild': {'id': GUILD, 'locale': 'fr', 'features': []},
        'app_permissions': '0', 'data': {'id': '333', 'name': 'whitelist', 'type': 1},
        'member': {
            'user': {'id': user_id, 'username': 'u', 'discriminator': '0', 'global_name': None, 'avatar': None},
            'roles': ['9'], 'permissions': permissions, 'joined_at': '2026-01-01T00:00:00+00:00',
            'deaf': False, 'mute': False, 'flags': 0,
        },
    })


def test_manage_guild_comes_from_the_interaction_payload():
    """Sans intent GUILDS, les rôles ne sont jamais en cache : guild_permissions est toujours vide.
    Seules les permissions calculées par Discord dans le payload font foi."""
    admin = B.context_from_interaction(_real_interaction('32'), 'whitelist add', {})
    member = B.context_from_interaction(_real_interaction('2048'), 'whitelist add', {})  # SEND_MESSAGES seul
    assert admin.is_manager is True
    assert member.is_manager is False


async def test_whitelist_remove_refuses_gitops_seed(store, settings):
    store.watchlist_add('fortios', source='values')
    reply = await handle(ctx(command='whitelist remove', options={'pattern': 'fortios'}), settings, store)
    assert reply.status == 'bad_request' and 'WHITELIST_SEED' in reply.content
    assert len(store.watchlist_all()) == 1


async def test_whitelist_remove_reports_every_deleted_kind(store, settings):
    store.watchlist_add('forti', kind='term', source='bot')
    store.watchlist_add('forti', kind='prefix', source='bot')
    reply = await handle(ctx(command='whitelist remove', options={'pattern': 'forti'}), settings, store)
    assert reply.status == 'ok' and 'term' in reply.content and 'prefix' in reply.content
    assert store.watchlist_all() == []


async def test_whitelist_add_refused_when_whitelist_disabled(store, settings):
    settings.whitelist_enabled = False
    reply = await handle(ctx(command='whitelist add', options={'pattern': 'fortios'}), settings, store)
    assert reply.status == 'bad_request' and 'WHITELIST_ENABLED' in reply.content
    assert store.watchlist_all() == []


@pytest.mark.parametrize('command', ['whitelist add', 'whitelist remove'])
async def test_whitelist_writes_without_table(store, settings, command):
    store._db.execute('DROP TABLE tech_whitelist')
    store._db.commit()
    reply = await handle(ctx(command=command, options={'pattern': 'fortios'}), settings, store)
    assert reply.status == 'bad_request' and 'non activée' in reply.content


async def test_whitelist_add_drops_short_aliases_before_storing(store, settings):
    await handle(ctx(command='whitelist add', options={'pattern': 'kubernetes', 'aliases': 'k8s,k'}), settings, store)
    assert store.watchlist_all()[0]['aliases'] == ['k8s']


async def test_public_flag_is_audited(store, settings, monkeypatch):
    calls = []
    await B._serve(_interaction(calls, settings, store), 'cve', {'id': 'CVE-2026-1'}, public=True)
    opts = json.loads(store.bot_command(store._db.execute('SELECT interaction_id FROM bot_commands').fetchone()[0])['options'])
    assert opts == {'id': 'CVE-2026-1', 'public': 'True'}


async def test_whitelist_remove_refuses_a_pattern_listed_in_the_seed(store, settings):
    """Ajouté par le bot AVANT d'entrer dans WHITELIST_SEED : la ligne garde source='bot', mais le seed
    la recréerait au cycle suivant — le retrait doit être refusé quand même."""
    store.watchlist_add('FortiOS', source='bot')
    settings.whitelist_seed = ['Kubernetes', 'fortios']
    reply = await handle(ctx(command='whitelist remove', options={'pattern': 'FORTIOS'}), settings, store)
    assert reply.status == 'bad_request' and 'WHITELIST_SEED' in reply.content
    assert len(store.watchlist_all()) == 1


async def test_whitelist_remove_keeps_seed_term_but_removes_bot_prefix(store, settings):
    """Le seed ne recrée que des `term` : un `prefix` ajouté par le bot reste retirable."""
    store.watchlist_add('forti', kind='term', source='values')
    store.watchlist_add('forti', kind='prefix', source='bot')
    reply = await handle(ctx(command='whitelist remove', options={'pattern': 'forti'}), settings, store)
    assert reply.status == 'ok' and 'prefix' in reply.content and 'WHITELIST_SEED' in reply.content
    assert [(r['kind'], r['source']) for r in store.watchlist_all()] == [('term', 'values')]


async def test_stats_distinguishes_empty_from_missing_whitelist(store, settings):
    reply = await handle(ctx(), settings, store)
    assert 'Whitelist techno : 0 entrée(s)' in reply.content


# --- /analyse ---


async def test_analyse_runs_once_at_a_time_and_respects_the_user_cooldown(store, settings, monkeypatch):
    import asyncio

    from cybernews_agent.delivery import analyse as A

    started, release = asyncio.Event(), asyncio.Event()

    async def slow(settings, _store, subject, **kw):
        started.set()
        await release.wait()
        return f'analyse de {subject}', 'ok', Path('/data/reports/analyse/x.json')

    monkeypatch.setattr(A, 'analyse', slow)
    B.reset_rate_limit()
    first = asyncio.create_task(handle(ctx(command='analyse', options={'sujet': 'CVE-2026-1'}, interaction_id='a-1', user_id='u-1'), settings, store))
    await started.wait()
    busy = await handle(ctx(command='analyse', options={'sujet': 'CVE-2026-2'}, interaction_id='a-2', user_id='u-2'), settings, store)
    assert busy.status == 'rate_limited' and 'en cours' in busy.content
    release.set()
    done = await first
    assert done.content == 'analyse de CVE-2026-1' and done.long and done.anchor == '/data/reports/analyse/x.json'
    assert done.thread == 'Analyse · CVE-2026-1'
    again = await handle(ctx(command='analyse', options={'sujet': 'CVE-2026-3'}, interaction_id='a-3', user_id='u-1'), settings, store)
    assert again.status == 'rate_limited' and 'réessaie dans' in again.content


async def test_analyse_can_be_disabled(store, settings):
    settings.analyse_enabled = False
    B.reset_rate_limit()
    reply = await handle(ctx(command='analyse', options={'sujet': 'CVE-2026-1'}, interaction_id='a-9'), settings, store)
    assert reply.status == 'bad_request'


async def test_serve_sends_a_long_reply_in_several_messages(store, settings, monkeypatch):
    from cybernews_agent.delivery.discord import CONTENT_MAX

    async def fake_handle(_c, _st, _se):
        return B.CmdReply(('mot ' * 900).strip(), long=True)

    monkeypatch.setattr(B, 'handle', fake_handle)
    calls = []
    await B._serve(_interaction(calls, settings, store), 'analyse', {'sujet': 'x'})
    sent = [c[1] for c in calls if c[0] == 'followup']
    assert len(sent) == 2 and all(len(part) <= CONTENT_MAX for part in sent) and ' '.join(sent) == ('mot ' * 900).strip()


class _IdFollowup:
    """Comme Discord : chaque message de suivi revient avec son id."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, dict]] = []

    async def send(self, content, **kw):
        from types import SimpleNamespace

        self.sent.append((content, kw))
        return SimpleNamespace(id=7000 + len(self.sent))


def test_analyse_is_public_by_default(store, settings):
    import inspect

    command = B.Bot(settings, store).tree.get_command('analyse')
    assert inspect.signature(command.callback).parameters['public'].default is True


class _ThreadClient:
    """Ce que _serve demande au client pour ouvrir un fil sous son message et y écrire."""

    def __init__(self, settings, store, refuse=False) -> None:
        from types import SimpleNamespace

        self.settings, self.store, self.started, self.posted = settings, store, [], []
        self.http = SimpleNamespace(start_thread_with_message=self._start)
        self.refuse = refuse

    async def _start(self, channel_id, message_id, **kw):
        if self.refuse:
            raise discord.HTTPException(type('R', (), {'status': 403, 'reason': 'Forbidden'})(), 'Missing Permissions')
        self.started.append((channel_id, message_id, kw))

    def get_partial_messageable(self, id, **kw):
        from types import SimpleNamespace

        async def send(content, **kw):
            self.posted.append((id, content))

        return SimpleNamespace(send=send)


ANALYSIS = "**Verdict**\nRCE critique, confirmé.\n\n**Ce que c'est**\n" + 'détail ' * 500 + "\n\n**À faire maintenant**\n1. Patcher."


async def _serve_analysis(store, settings, monkeypatch, tmp_path, *, public=True, refuse=False):
    import discord  # noqa: F401

    context = tmp_path / 'a.json'
    context.write_text('{"kind": "analyse"}')

    async def fake_handle(_c, _st, _se):
        return B.CmdReply(ANALYSIS, long=True, anchor=str(context), thread='Analyse · CVE-2026-1')

    monkeypatch.setattr(B, 'handle', fake_handle)
    settings.qa_enabled = True
    interaction = _interaction([], settings, store)
    interaction.followup, interaction.client = _IdFollowup(), _ThreadClient(settings, store, refuse)
    await B._serve(interaction, 'analyse', {'sujet': 'CVE-2026-1'}, public=public)
    return interaction, str(context)


async def test_a_public_analysis_puts_its_verdict_in_the_channel_and_the_rest_in_a_thread(store, settings, monkeypatch, tmp_path):
    interaction, context = await _serve_analysis(store, settings, monkeypatch, tmp_path)
    (head, _kw), = interaction.followup.sent                                     # un seul message dans le salon
    assert 'Analyse · CVE-2026-1' in head and 'RCE critique, confirmé.' in head and 'détail' not in head
    client = interaction.client
    assert client.started == [(interaction.channel_id, 7001, {'name': 'Analyse · CVE-2026-1', 'auto_archive_duration': 1440})]
    assert len(client.posted) >= 2 and all(thread_id == 7001 for thread_id, _ in client.posted)   # la suite, dans le fil
    body = '\n'.join(part for _, part in client.posted)
    assert "**Ce que c'est**" in body and '1. Patcher.' in body and 'mentionn' in client.posted[-1][1]
    assert store.discord_message_report('7001') == context                       # le fil porte l'id du message : le Q&A y répond


async def test_without_a_thread_the_whole_analysis_stays_in_the_channel(store, settings, monkeypatch, tmp_path):
    for kw in ({'refuse': True}, {'public': False}):                             # fil refusé par Discord, ou réponse visible de toi seul
        interaction, _context = await _serve_analysis(store, settings, monkeypatch, tmp_path, **kw)
        sent = '\n'.join(part for part, _kw in interaction.followup.sent)
        assert len(interaction.followup.sent) >= 2 and '1. Patcher.' in sent and interaction.client.posted == []
        store._db.execute('DELETE FROM discord_messages')
        store._db.execute('DELETE FROM bot_commands')


# --- /feed add, /feed remove ---


@pytest.fixture
def valid_feed(monkeypatch):
    """Le flux distant, simulé : deux articles déjà publiés."""
    from cybernews_agent import feeds as F

    asked = []

    async def validate_feed(url, _settings, _client):
        asked.append(url)
        if 'broken' in url:
            raise B.UserInputError('ce lien ne renvoie pas un flux RSS ou Atom.')
        return 'Blog Sécu', [F.FeedItem(title='Ancien 1', link='https://blog.example/1', guid='g1', published='', summary=''),
                             F.FeedItem(title='Ancien 2', link='https://blog.example/2', guid='g2', published='', summary='', published_ts=1.6e9)]

    monkeypatch.setattr(F, 'validate_feed', validate_feed)
    return asked


def _add(**options):
    return ctx(command='feed add', options={'name': 'blog-secu', 'url': 'https://blog.example/rss', **options},
               interaction_id=f'fa-{len(options)}-{options.get("name", "")}-{options.get("url", "")[-6:]}')


async def test_feed_add_validates_stores_and_marks_the_existing_articles_as_seen(store, settings, valid_feed):
    import hashlib

    from cybernews_agent.feeds import all_feeds

    B.reset_rate_limit()
    reply = await handle(_add(category='alertes', weight='1.5'), settings, store)
    assert reply.status == 'ok' and 'Blog Sécu' in reply.content and '2 article' in reply.content
    assert 'Dernier article : 2020-09-13' in reply.content and '90 jours' in reply.content   # flux abandonné : signalé, pas refusé
    added = next(f for f in all_feeds(settings, store) if f.name == 'blog-secu')
    assert (added.url, added.category, added.weight, added.managed) == ('https://blog.example/rss', 'alertes', 1.5, True)
    # pas d'avalanche au premier relevé : ce qui est déjà publié ne sera ni alerté ni mis au digest
    assert all(store.is_seen('blog-secu', hashlib.sha256(guid).hexdigest()) for guid in (b'g1', b'g2'))
    listed = await handle(ctx(command='feed list', interaction_id='fl-1', user_id='u-2'), settings, store)
    assert '`blog-secu`' in listed.content and 'ajouté ici' in listed.content


@pytest.mark.parametrize('options, expected', [
    ({'name': 'Mon Flux !'}, 'nom'),                                   # nom : minuscules, chiffres, tirets
    ({'name': 'cert-fr'}, 'existe déjà'),                              # nom d'un flux de la configuration
    ({'url': 'https://broken.example/x'}, 'RSS ou Atom'),              # la raison de la validation est rendue telle quelle
    ({'category': 'pub'}, 'catégorie'),
    ({'weight': '9'}, 'poids'),
])
async def test_feed_add_refuses_what_it_cannot_vouch_for(store, settings, valid_feed, options, expected):
    B.reset_rate_limit()
    reply = await handle(_add(**options), settings, store)
    assert reply.status == 'bad_request' and expected in reply.content
    assert store.feeds_added() == []


async def test_feed_add_refuses_a_duplicate_url_and_a_full_list(store, settings, valid_feed):
    B.reset_rate_limit()
    assert (await handle(_add(), settings, store)).status == 'ok'
    B.reset_rate_limit()
    twice = await handle(_add(name='autre-nom'), settings, store)
    assert twice.status == 'bad_request' and 'blog-secu' in twice.content
    settings.feeds_max = len(B._feed_names(settings, store))
    B.reset_rate_limit()
    full = await handle(_add(name='de-trop', url='https://autre.example/rss'), settings, store)
    assert full.status == 'bad_request' and 'maximum' in full.content


async def test_feed_add_and_remove_need_the_admin_channel_and_manage_guild(store, settings, valid_feed):
    for command, options in (('feed add', {'name': 'blog-secu', 'url': 'https://blog.example/rss'}), ('feed remove', {'name': 'blog-secu'})):
        B.reset_rate_limit()
        assert (await handle(ctx(command=command, options=options, channel_id='555', interaction_id=f'{command}-c'), settings, store)).status == 'denied'
        B.reset_rate_limit()
        assert (await handle(ctx(command=command, options=options, is_manager=False, interaction_id=f'{command}-m'), settings, store)).status == 'denied'
    assert valid_feed == [] and store.feeds_added() == []                # refusé avant tout appel réseau


async def test_feed_remove_only_removes_what_was_added_from_discord(store, settings, valid_feed):
    B.reset_rate_limit()
    await handle(_add(), settings, store)
    B.reset_rate_limit()
    seed = await handle(ctx(command='feed remove', options={'name': 'cert-fr'}, interaction_id='fr-1'), settings, store)
    assert seed.status == 'bad_request' and 'configuration' in seed.content
    B.reset_rate_limit()
    gone = await handle(ctx(command='feed remove', options={'name': 'blog-secu'}, interaction_id='fr-2'), settings, store)
    assert gone.status == 'ok' and store.feeds_added() == [] and store.feed_state('blog-secu') is None
    B.reset_rate_limit()
    assert (await handle(ctx(command='feed remove', options={'name': 'blog-secu'}, interaction_id='fr-3'), settings, store)).status == 'bad_request'


async def test_every_interaction_received_is_logged(store, settings, caplog):
    from types import SimpleNamespace

    client = B.Bot(settings, store)
    with caplog.at_level('INFO', logger='cybernews.bot'):
        await client.on_interaction(SimpleNamespace(id=42, type=discord.InteractionType.application_command,
                                                    data={'name': 'feed'}, guild_id=999))   # même d'une autre guilde
    assert 'interaction 42 reçue : application_command feed (guilde 999)' in caplog.text
