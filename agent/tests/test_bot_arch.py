import itertools
from pathlib import Path

import pytest
import yaml

from cybernews_agent.intel.architecture import validate_seed
from cybernews_agent.delivery.bot import CmdContext, handle, reset_rate_limit
from cybernews_agent.config import Settings
from cybernews_agent.store import Store

FEEDS = Path(__file__).parents[1] / 'feeds.yaml'
SEED = Path(__file__).parents[1] / 'architecture.yaml'
GUILD, ADMIN_CHANNEL = '42', '100'
_ids = itertools.count(1)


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
        discord_bot_token='t', discord_guild_id=GUILD, discord_admin_channel_ids=ADMIN_CHANNEL,
        discord_webhook_url='https://discord.com/api/webhooks/1/abc', feeds_config=FEEDS,
        architecture_enabled=True, architecture_config=SEED,
        bot_command_cooldown_s=0.0, bot_max_commands_per_min=1000,  # les tests enchaînent les commandes
    )


def ctx(command: str, **options) -> CmdContext:
    return CmdContext(command=command, options={k: str(v) for k, v in options.items()},
                      interaction_id=f'i-{next(_ids)}', guild_id=GUILD, channel_id=ADMIN_CHANNEL,
                      user_id='u-1', is_manager=True)


async def run(settings, store, command, **options):
    return await handle(ctx(command, **options), settings, store)


@pytest.mark.parametrize('command, options', [
    ('arch add', {'layer': 'edge', 'name': 'Caddy2', 'aliases': ''}),
    ('arch edit', {'component': 'HAProxy', 'new_name': 'HAProxy CE'}),
    ('arch remove', {'component': 'HAProxy'}),
    ('arch layer', {'layer': 'edge', 'action': 'exposure', 'value': 'internal'}),
])
async def test_writes_need_admin_channel_and_manage_guild(store, settings, command, options):
    wrong_channel = CmdContext(command=command, options=options, interaction_id='w-1', guild_id=GUILD,
                               channel_id='999', user_id='u', is_manager=True)
    assert (await handle(wrong_channel, settings, store)).status == 'denied'
    not_manager = CmdContext(command=command, options=options, interaction_id='w-2', guild_id=GUILD,
                             channel_id=ADMIN_CHANNEL, user_id='u', is_manager=False)
    assert (await handle(not_manager, settings, store)).status == 'denied'
    assert store.arch_components() == []                                        # rien n'a été écrit (carte pas même graînée)


async def test_reads_work_anywhere_and_summarize_layers(store, settings):
    reader = CmdContext(command='arch list', options={}, interaction_id='r-1', guild_id=GUILD,
                        channel_id='999', user_id='u', is_manager=False)
    reply = await handle(reader, settings, store)
    assert reply.status == 'ok' and 'Réseau & front' in reply.content and 'edge' in reply.content
    detail = await run(settings, store, 'arch list', layer='Réseau & front')
    assert 'HAProxy' in detail.content and 'dépend de' in detail.content
    assert (await run(settings, store, 'arch list', layer='nope')).status == 'bad_request'


async def test_disabled_map_refuses_everything(store, settings):
    off = settings.model_copy(update={'architecture_enabled': False})
    for cmd in ('arch list', 'arch export'):
        assert (await run(off, store, cmd)).status == 'bad_request'


async def test_add_then_duplicate_then_unknown_layer(store, settings):
    ok = await run(settings, store, 'arch add', layer='data', name='Apache Druid', aliases='druid, db')
    assert ok.status == 'ok' and 'ajouté' in ok.content
    comp = next(c for c in store.arch_components() if c['name'] == 'Apache Druid')
    assert comp['aliases'] == ['druid'] and comp['source'] == 'bot'              # alias de 2 caractères écarté
    dup = await run(settings, store, 'arch add', layer='edge', name='apache  DRUID!')
    assert dup.status == 'bad_request' and 'déjà' in dup.content
    bad = await run(settings, store, 'arch add', layer='nope', name='Foo Bar')
    assert bad.status == 'bad_request' and '`edge`' in bad.content              # liste les couches valides


async def test_add_guardrails(store, settings):
    assert (await run(settings, store, 'arch add', layer='edge', name='Go')).status == 'bad_request'        # trop court
    assert (await run(settings, store, 'arch add', layer='edge', name='CVE-2026-1234')).status == 'bad_request'
    many = ','.join(f'alias{i}x' for i in range(11))
    assert (await run(settings, store, 'arch add', layer='edge', name='Thing', aliases=many)).status == 'bad_request'
    wide = await run(settings, store, 'arch add', layer='edge', name='Java')
    assert wide.status == 'ok' and 'ambigu' in wide.content                      # accepté mais signalé
    tiny = settings.model_copy(update={'architecture_max_components': 1})
    assert 'pleine' in (await run(tiny, store, 'arch add', layer='edge', name='Another One')).content


async def test_edit_rename_move_aliases_and_errors(store, settings):
    await run(settings, store, 'arch list')                                      # graine la carte
    ok = await run(settings, store, 'arch edit', component='HAProxy', new_name='HAProxy CE', layer='app-front',
                   add_aliases='haproxy community')
    assert ok.status == 'ok'
    comp = next(c for c in store.arch_components() if c['name'] == 'HAProxy CE')
    assert comp['layer'] == 'app-front' and 'haproxy community' in comp['aliases']
    assert (await run(settings, store, 'arch edit', component='HAProxy CE')).status == 'bad_request'    # rien à modifier
    assert (await run(settings, store, 'arch edit', component='inconnu', layer='edge')).status == 'bad_request'
    assert (await run(settings, store, 'arch edit', component='HAProxy CE', layer='nope')).status == 'bad_request'
    assert (await run(settings, store, 'arch edit', component='HAProxy CE', new_name='NGINX')).status == 'bad_request'


async def test_remove_seed_component_is_disabled_and_add_revives_it(store, settings):
    await run(settings, store, 'arch list')
    gone = await run(settings, store, 'arch remove', component='HAProxy')
    assert gone.status == 'ok' and 'désactivé' in gone.content
    await run(settings, store, 'arch list')                                      # re-graine : ne revient pas
    assert 'HAProxy' not in [c['name'] for c in store.arch_components()]
    assert (await run(settings, store, 'arch remove', component='HAProxy')).status == 'bad_request'
    assert 'réactivé' in (await run(settings, store, 'arch add', layer='edge', name='HAProxy')).content
    await run(settings, store, 'arch add', layer='edge', name='Temp Thing')
    assert 'supprimé' in (await run(settings, store, 'arch remove', component='Temp Thing')).content


async def test_layer_actions_and_cycle_refusal(store, settings):
    await run(settings, store, 'arch list')
    assert (await run(settings, store, 'arch layer', layer='edge', action='exposure', value='dmz')).status == 'bad_request'
    assert (await run(settings, store, 'arch layer', layer='edge', action='exposure', value='internal')).status == 'ok'
    assert (await run(settings, store, 'arch layer', layer='data', action='transversal', value='oui')).status == 'ok'
    assert (await run(settings, store, 'arch layer', layer='data', action='transversal', value='peut-être')).status == 'bad_request'
    cyc = await run(settings, store, 'arch layer', layer='os-hardware', action='depends_on', value='edge')
    assert cyc.status == 'bad_request' and 'circulaire' in cyc.content
    assert (await run(settings, store, 'arch layer', layer='core-libs', action='depends_on', value='dns-time')).status == 'ok'
    assert (await run(settings, store, 'arch layer', layer='core-libs', action='not_depends_on', value='dns-time')).status == 'ok'
    created = await run(settings, store, 'arch layer', layer='mesh', action='create', value='Service mesh')
    assert created.status == 'ok' and 'mesh' in [layer['id'] for layer in store.arch_layers()]
    assert (await run(settings, store, 'arch layer', layer='Bad Id!', action='create', value='x')).status == 'bad_request'
    assert (await run(settings, store, 'arch layer', layer='edge', action='bogus', value='x')).status == 'bad_request'


async def test_test_command_reports_layer_and_priorities(store, settings):
    hit = await run(settings, store, 'arch test', text='Critical Kubernetes kubelet flaw')
    assert 'Plateforme' in hit.content and 'P2' in hit.content and 'KEV' in hit.content
    miss = await run(settings, store, 'arch test', text='Flaw in Acme Widget')
    assert 'Aucun composant' in miss.content


async def test_show_command(store, settings):
    reply = await run(settings, store, 'arch show', component='kubelet')           # trouvé par alias
    assert 'Kubernetes' in reply.content and 'graine' in reply.content and 'P' in reply.content
    assert (await run(settings, store, 'arch show', component='inconnu')).status == 'bad_request'


async def test_export_is_a_valid_seed_and_reflects_edits(store, settings):
    await run(settings, store, 'arch add', layer='data', name='Apache Druid', aliases='druid')
    reply = await run(settings, store, 'arch export')
    assert reply.file is not None and reply.file[0] == 'architecture.yaml'
    data = validate_seed(yaml.safe_load(reply.file[1].decode()))
    assert any(c['name'] == 'Apache Druid' for layer in data['layers'] for c in layer['components'])


async def test_mutations_are_audited(store, settings):
    await run(settings, store, 'arch add', layer='data', name='Apache Druid')
    rows = [store.bot_command(r[0]) for r in store._db.execute("SELECT interaction_id FROM bot_commands WHERE command = 'arch add'").fetchall()]
    assert [(r['command'], r['status']) for r in rows] == [('arch add', 'ok')]


async def test_layer_lookup_is_exact_before_fuzzy_so_numbered_layers_do_not_collide(store, settings):
    await run(settings, store, 'arch list')
    assert (await run(settings, store, 'arch layer', layer='tier-1', action='create', value='Zone 1')).status == 'ok'
    assert (await run(settings, store, 'arch layer', layer='tier-2', action='create', value='Zone 2')).status == 'ok'
    assert (await run(settings, store, 'arch add', layer='tier-2', name='Foo Server')).status == 'ok'
    assert next(c for c in store.arch_components() if c['name'] == 'Foo Server')['layer'] == 'tier-2'
    assert (await run(settings, store, 'arch layer', layer='Zone 2', action='exposure', value='internet')).status == 'ok'
    layers = {layer['id']: layer['exposure'] for layer in store.arch_layers()}
    assert layers['tier-2'] == 'internet' and layers['tier-1'] == 'internal'         # la bonne couche est modifiée


async def test_edit_refuses_more_than_ten_aliases(store, settings):
    await run(settings, store, 'arch list')
    ok = await run(settings, store, 'arch edit', component='HAProxy', add_aliases=','.join(f'{w} alias' for w in ('alpha', 'bravo', 'charlie', 'delta', 'echo', 'foxtrot', 'golf', 'hotel')))
    assert ok.status == 'ok'
    over = await run(settings, store, 'arch edit', component='HAProxy', add_aliases='one more, and more, overflow')
    assert over.status == 'bad_request' and 'alias max' in over.content


async def test_rename_of_seed_component_survives_the_next_command(store, settings):
    await run(settings, store, 'arch list')
    assert (await run(settings, store, 'arch edit', component='HAProxy', new_name='HAProxy CE')).status == 'ok'
    await run(settings, store, 'arch list')                                          # re-graine à chaque commande
    names = [c['name'] for c in store.arch_components()]
    assert 'HAProxy CE' in names and 'HAProxy' not in names
