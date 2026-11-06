"""Bot Discord — slash commands (gateway, guild-scoped) et Q&A en thread (opt-in, voir qa.py).

Le handler est pur : `handle(CmdContext, Store, Settings) -> CmdReply`, aucun socket, donc
testable directement. Le client discord.py ne fait que traduire une interaction en CmdContext
et renvoyer la réponse en éphémère.

Choix : gateway (WSS) et non endpoint HTTP d'interactions → pas d'Ingress, pas de port public,
pas de vérification Ed25519. Les commandes sont enregistrées sur UNE guilde (sync instantané).
"""

import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import discord
from discord import app_commands

from .config import Settings, load_feeds
from . import qa as qa_mod
from .discord import CONTENT_MAX, _truncate
from .models import mistral_responses
from .report import md_escape
from .store import Store
from .watchlist import MIN_LEN, compile_rules, normalize

log = logging.getLogger('cybernews.bot')

# exigent canal admin + MANAGE_GUILD (vérifiés ici : Discord ne sait pas restreindre une sous-commande)
MUTATING = frozenset({'feed pause', 'feed resume', 'whitelist add', 'whitelist remove'})
MAX_PATTERN_LEN = 100
MAX_ALIASES = 10
PUBLIC_HELP = 'Afficher la réponse à tout le salon (défaut : visible par toi seul)'
MAX_PAUSE_S = 30 * 86400
_DURATION_RE = re.compile(r'^(\d{1,3})\s*([mhd])$', re.IGNORECASE)
_CVE_RE = re.compile(r'^CVE-\d{4}-\d{4,}$')


@dataclass(frozen=True)
class CmdContext:
    """Tout ce que le handler a besoin de savoir d'une interaction — rien de discord.py."""
    command: str
    options: dict[str, str] = field(default_factory=dict)
    interaction_id: str = ''
    guild_id: str | None = None
    channel_id: str | None = None
    user_id: str = ''
    is_manager: bool = False  # interaction.permissions.manage_guild : calculé par Discord dans le payload


@dataclass(frozen=True)
class CmdReply:
    content: str
    status: str = 'ok'  # ok | denied | rate_limited | duplicate | bad_request | error | unknown


class RateLimiter:
    """Cooldown par utilisateur + plafond global par minute, en mémoire (1 replica, PVC RWO)."""

    def __init__(self, cooldown_s: float, per_minute: int) -> None:
        self.cooldown_s = cooldown_s
        self.per_minute = per_minute
        self._last: dict[str, float] = {}
        self._global: list[float] = []

    def allow(self, user_id: str, now: float) -> bool:
        self._global = [t for t in self._global if now - t < 60]
        if len(self._global) >= self.per_minute:
            return False
        last = self._last.get(user_id)
        if last is not None and now - last < self.cooldown_s:
            return False
        if len(self._last) > 1000:  # borne mémoire : on oublie les utilisateurs inactifs
            self._last = {u: t for u, t in self._last.items() if now - t < 3600}
        self._last[user_id] = now
        self._global.append(now)
        return True


_limiter: RateLimiter | None = None


def _get_limiter(settings: Settings) -> RateLimiter:
    global _limiter
    if (
        _limiter is None
        or _limiter.cooldown_s != settings.bot_command_cooldown_s
        or _limiter.per_minute != settings.bot_max_commands_per_min
    ):
        _limiter = RateLimiter(settings.bot_command_cooldown_s, settings.bot_max_commands_per_min)
    return _limiter


def reset_rate_limit() -> None:
    """Tests : repartir d'un limiteur vierge."""
    global _limiter
    _limiter = None


async def handle(ctx: CmdContext, store: Store, settings: Settings) -> CmdReply:
    """Point d'entrée unique. Guards dans l'ordre : guilde → canal admin → MANAGE_GUILD →
    idempotence → rate-limit → commande. Toute interaction est auditée dans bot_commands."""

    def deny(content: str, status: str = 'denied', error: str | None = None) -> CmdReply:
        reply = CmdReply(content, status=status)
        try:
            _record(store, ctx, reply, error)
        except Exception:  # l'interaction est déjà deferred : le refus doit être rendu quand même
            log.exception('bot audit insert failed for %s', ctx.command)
        return reply

    # 1. DM ou autre guilde : on ignore (aucune réponse visible) mais on audite
    if ctx.guild_id is None or str(ctx.guild_id) != str(settings.discord_guild_id):
        return deny('', error='dm or foreign guild')
    # 2. allowlist de salons admin — vide = écritures désactivées
    if ctx.command in MUTATING:
        if not settings.discord_admin_channel_ids:
            return deny('Écritures désactivées : `DISCORD_ADMIN_CHANNEL_IDS` est vide.')
        if str(ctx.channel_id) not in settings.discord_admin_channel_ids:
            return deny('Canal non autorisé pour cette commande.')
        # 3. MANAGE_GUILD, vérifié par Discord côté serveur (jamais un filtre client)
        if not ctx.is_manager:
            return deny('Permission `Gérer le serveur` requise.')
    from . import metrics as M

    try:
        # 4. idempotence, claim-then-execute : l'interaction est réservée AVANT exécution, donc un retry
        #    Discord arrivant pendant une commande lente est reconnu et ne ré-exécute pas la mutation.
        #    Avant le rate-limit pour qu'un retry ne consomme pas le quota.
        if not store.bot_command_claim(
            ctx.interaction_id, ctx.command, ctx.options,
            guild_id=ctx.guild_id, channel_id=ctx.channel_id, user_id=ctx.user_id,
        ):
            M.BOT_COMMANDS.labels(ctx.command, 'duplicate').inc()  # visible, sans réécrire l'audit
            return CmdReply('Commande déjà traitée.', status='duplicate')
        # 5. rate-limit (mémoire)
        if not _get_limiter(settings).allow(ctx.user_id, time.monotonic()):
            reply = CmdReply('Trop de commandes — réessaie dans quelques secondes.', status='rate_limited')
        else:
            reply = await _dispatch(ctx, store, settings)
        error = None
    except Exception as e:
        log.exception('bot command %s failed', ctx.command)
        reply, error = CmdReply('Erreur interne — voir les logs du pod.', status='error'), f'{type(e).__name__}: {e}'
    M.BOT_COMMANDS.labels(ctx.command, reply.status).inc()
    try:
        store.bot_command_finish(ctx.interaction_id, reply.status, error)
    except Exception:
        log.exception('bot audit update failed for %s', ctx.command)  # la réponse part quand même
    return reply


def _record(store: Store, ctx: CmdContext, reply: CmdReply, error: str | None = None) -> None:
    from . import metrics as M

    M.BOT_COMMANDS.labels(ctx.command, reply.status).inc()
    store.bot_command_record(
        ctx.interaction_id, ctx.command, ctx.options,
        guild_id=ctx.guild_id, channel_id=ctx.channel_id, user_id=ctx.user_id,
        status=reply.status, error=error,
    )


async def _dispatch(ctx: CmdContext, store: Store, settings: Settings) -> CmdReply:
    match ctx.command:
        case 'stats':
            return _stats(store, settings)
        case 'cve':
            return _cve(store, ctx.options.get('id', ''))
        case 'feed list':
            return _feed_list(store, settings)
        case 'feed pause':
            return _feed_pause(store, settings, ctx.options.get('name', ''), ctx.options.get('duration', ''))
        case 'feed resume':
            return _feed_resume(store, settings, ctx.options.get('name', ''))
        case 'whitelist list':
            return _whitelist_list(store)
        case 'whitelist add':
            o = ctx.options
            return _whitelist_add(
                store, settings, o.get('pattern', ''), o.get('kind') or 'term', o.get('aliases', ''), ctx.user_id
            )
        case 'whitelist remove':
            return _whitelist_remove(store, settings, ctx.options.get('pattern', ''))
    return CmdReply('Commande inconnue.', status='unknown')


# --- commandes -------------------------------------------------------------


def _stats(store: Store, settings: Settings) -> CmdReply:
    """Runs 24 h, tokens, santé des feeds, whitelist, taille de la base. Jamais de secret ni d'URL."""
    runs = store.runs_summary(datetime.now().astimezone() - timedelta(hours=24))
    lines = [
        '**Veille CTI — 24 h**',
        f'Runs : {runs["ok"]} ok · {runs["err"]} erreur(s)',
        f'Tokens LLM : {runs["tokens"]}',
        f'Base : {store.db_size_bytes() / 1024:.0f} Kio',
    ]
    states = store.feed_states()
    if states:
        lines.append('**Feeds**')
        lines += [f'· `{md_escape(name)}` — {_health(st)}' for name, st in sorted(states.items())]
    count = store.whitelist_count()
    lines.append('Whitelist techno : non activée' if count is None else f'Whitelist techno : {count} entrée(s)')
    return CmdReply('\n'.join(lines))


def _health(st: dict) -> str:
    now = datetime.now().astimezone()

    def future(key: str) -> datetime | None:
        try:
            when = datetime.fromisoformat(st[key]) if st.get(key) else None
        except ValueError:
            return None
        return when if when and when > now else None

    if paused := future('paused_until'):
        return f'⏸ en pause jusqu\'à {paused:%Y-%m-%d %H:%M}'
    if backoff := future('disabled_until'):
        return f'⏳ backoff jusqu\'à {backoff:%Y-%m-%d %H:%M}'
    if st.get('consecutive_failures'):
        return f'⚠️ {st["consecutive_failures"]} échec(s) consécutif(s)'
    last = st.get('last_success')
    if not last:
        return 'jamais vu'
    try:
        age = now - datetime.fromisoformat(last)
    except ValueError:
        return 'état illisible'
    return f'ok (dernier fetch il y a {age.total_seconds() / 3600:.1f} h)'


def _cve(store: Store, raw: str) -> CmdReply:
    cve = raw.strip().upper()
    if not _CVE_RE.match(cve):
        return CmdReply('Identifiant attendu : `CVE-AAAA-NNNN`.', status='bad_request')
    d = store.cve_detail(cve)
    now = datetime.now().astimezone()

    def age(iso: str | None) -> str:
        if not iso:
            return 'âge inconnu'
        try:
            delta = now - datetime.fromisoformat(iso)
        except ValueError:
            return 'âge inconnu'
        return f'il y a {delta.total_seconds() / 3600:.1f} h'

    lines = [f'**{md_escape(cve)}**']
    kev = d['kev']
    if kev:
        added = md_escape(str(kev.get('dateAdded', '?')))
        ransom = ' · rançongiciel connu' if str(kev.get('knownRansomwareCampaignUse', '')).lower() == 'known' else ''
        lines.append(f'KEV : oui, ajoutée le {added}{ransom} (cache {age(d["kev_fetched_at"])})')
    else:
        lines.append(f'KEV : non listée (cache {age(d["kev_fetched_at"]) if d["kev_fetched_at"] else "vide"})')
    if d['epss'] is not None:
        lines.append(f'EPSS : {d["epss"]:.1%} (cache {age(d["epss_fetched_at"])})')
    else:
        lines.append('EPSS : pas de score en cache')
    if d['reports']:
        lines.append('**Rapports**')
        lines += [
            f'· {r["date"]} · `{md_escape(r["feed"])}` · {md_escape(str(r["severity"]))}'
            + (' · ⚠️ ITW' if r['exploited_in_wild'] else '')
            for r in d['reports']
        ]
    else:
        lines.append('Aucun rapport passé ne la référence.')
    return CmdReply('\n'.join(lines))


def _feed_names(settings: Settings) -> list[str]:
    try:
        return [f.name for f in load_feeds(settings.feeds_config)]
    except Exception:
        log.exception('feeds.yaml illisible')
        return []


def _feed_list(store: Store, settings: Settings) -> CmdReply:
    feeds = load_feeds(settings.feeds_config) if settings.feeds_config.exists() else []
    if not feeds:
        return CmdReply('Aucun flux configuré (feeds.yaml).', status='bad_request')
    lines = ['**Flux**']
    for f in feeds:
        st = store.feed_state(f.name)
        state = _health(st) if st else 'jamais vu'
        lines.append(f'· `{md_escape(f.name)}` ({md_escape(f.category)}) — {state}')
    return CmdReply('\n'.join(lines))


def _feed_pause(store: Store, settings: Settings, name: str, duration: str) -> CmdReply:
    name = name.strip()
    if name not in _feed_names(settings):
        return CmdReply(f'Flux inconnu : `{md_escape(name)}`.', status='bad_request')
    m = _DURATION_RE.match(duration.strip())
    if not m:
        return CmdReply('Durée requise, ex. `30m`, `2h`, `1d`.', status='bad_request')
    seconds = min(int(m.group(1)) * {'m': 60, 'h': 3600, 'd': 86400}[m.group(2).lower()], MAX_PAUSE_S)
    until = datetime.now().astimezone() + timedelta(seconds=seconds)
    store.feed_pause(name, until.isoformat())
    return CmdReply(f'⏸ `{md_escape(name)}` en pause jusqu\'à {until:%Y-%m-%d %H:%M}.')


def _feed_resume(store: Store, settings: Settings, name: str) -> CmdReply:
    name = name.strip()
    if name not in _feed_names(settings):
        return CmdReply(f'Flux inconnu : `{md_escape(name)}`.', status='bad_request')
    store.feed_resume(name)
    return CmdReply(f'▶️ `{md_escape(name)}` repris (le backoff automatique reste indépendant).')


def _whitelist_list(store: Store) -> CmdReply:
    rows = store.whitelist_rows()
    if rows is None:
        return CmdReply('Whitelist techno non activée (schéma sans `tech_whitelist`).')
    if not rows:
        return CmdReply('Whitelist techno vide.')
    lines = [f'**Whitelist techno** ({len(rows)})']
    lines += [f'· `{md_escape(r["pattern"])}` ({md_escape(str(r["kind"]))}, {r["hits"] or 0} hit(s))' for r in rows[:30]]
    if len(rows) > 30:
        lines.append(f'… et {len(rows) - 30} autre(s)')
    return CmdReply('\n'.join(lines))


def _whitelist_add(store: Store, settings: Settings, pattern: str, kind: str, aliases: str, user_id: str) -> CmdReply:
    """Mêmes règles que la CLI (compile_rules) : pas de regex, pas d'identifiant CVE, 3 car. min, cap."""
    if not settings.whitelist_enabled:
        return CmdReply('Whitelist désactivée (`WHITELIST_ENABLED=false`).', status='bad_request')
    pattern = pattern.strip()
    alias_list = [a.strip() for a in aliases.split(',') if a.strip()]
    if kind not in ('term', 'prefix'):
        return CmdReply('Type attendu : `term` ou `prefix`.', status='bad_request')
    if not pattern or len(pattern) > MAX_PATTERN_LEN or any(len(a) > MAX_PATTERN_LEN for a in alias_list):
        return CmdReply(f'Pattern requis, {MAX_PATTERN_LEN} caractères max.', status='bad_request')
    if len(alias_list) > MAX_ALIASES:
        return CmdReply(f'{MAX_ALIASES} alias max.', status='bad_request')
    rows = store.whitelist_rows()
    if rows is None:
        return CmdReply('Whitelist techno non activée (schéma sans `tech_whitelist`).', status='bad_request')
    rules, warnings = compile_rules([{'pattern': pattern, 'kind': kind, 'aliases': alias_list}], max_entries=1)
    if not rules:
        return CmdReply('Refusé : ' + md_escape('; '.join(warnings) or 'pattern inutilisable'), status='bad_request')
    if any(r['norm'] == rules[0].norm and r['kind'] == kind for r in rows):
        return CmdReply(f'`{md_escape(pattern)}` est déjà dans la whitelist.', status='bad_request')
    if len(rows) >= settings.whitelist_max_entries:
        return CmdReply(f'Whitelist pleine ({settings.whitelist_max_entries} entrées max).', status='bad_request')
    kept = [a for a in alias_list if len(normalize(a)) >= MIN_LEN]  # même filtre que compile_rules
    if not store.watchlist_add(pattern, kind=kind, aliases=kept, added_by=f'discord:{user_id}', source='bot'):
        return CmdReply(f'`{md_escape(pattern)}` est déjà dans la whitelist.', status='bad_request')  # course
    lines = [f'🎯 ajouté : `{md_escape(pattern)}` ({kind})']
    lines += [f'⚠️ {md_escape(w)}' for w in warnings]
    return CmdReply('\n'.join(lines))


def _whitelist_remove(store: Store, settings: Settings, pattern: str) -> CmdReply:
    rows = store.whitelist_rows()
    if rows is None:
        return CmdReply('Whitelist techno non activée (schéma sans `tech_whitelist`).', status='bad_request')
    shown = md_escape(pattern.strip()[:MAX_PATTERN_LEN])
    norm = normalize(pattern.strip()[:MAX_PATTERN_LEN])
    matched = [r for r in rows if r['norm'] == norm]
    if not matched:
        return CmdReply(f'`{shown}` introuvable dans la whitelist.', status='bad_request')
    # le seed (source 'values', ou listé dans WHITELIST_SEED) est ré-appliqué en `term` à chaque cycle :
    # le retirer ici serait annulé quelques minutes plus tard
    seeded = {normalize(p) for p in settings.whitelist_seed}

    def protected(r: dict) -> bool:
        return r['source'] == 'values' or (r['norm'] in seeded and r['kind'] == 'term')

    removable = [r for r in matched if not protected(r)]
    seed_note = f'`{shown}` vient de `WHITELIST_SEED` (GitOps) : retire-le des values puis redéploie.'
    if not removable:
        return CmdReply(seed_note, status='bad_request')
    for r in removable:
        store.watchlist_remove(norm, r['kind'])
    kinds = ', '.join(sorted(str(r['kind']) for r in removable))
    lines = [f'🗑️ retiré : `{shown}` ({kinds})']
    if len(removable) < len(matched):
        lines.append('Le `term` reste : ' + seed_note)
    return CmdReply('\n'.join(lines))


# --- client discord.py -----------------------------------------------------


class Bot(discord.Client):
    """Client gateway. Slash commands seules : intents=0. Avec le Q&A en thread : guilds + guild_messages +
    message_content (privilégié, à activer dans le portail Discord)."""

    def __init__(self, settings: Settings, store: Store, *, qa: bool = False) -> None:
        intents = discord.Intents.none()
        if qa:
            intents.guilds = intents.guild_messages = intents.message_content = True
        super().__init__(intents=intents)
        self.settings = settings
        self.store = store
        self.qa = qa
        self.qa_model = mistral_responses(settings.qa_model, settings) if qa else None
        self.tree = app_commands.CommandTree(self)
        self.guild = discord.Object(id=int(settings.discord_guild_id))
        self._synced = False
        _register(self.tree)
        self.tree.copy_global_to(guild=self.guild)  # sync(guild=) n'envoie que les commandes de la guilde

    async def on_ready(self) -> None:
        from . import metrics as M

        M.BOT_CONNECTED.set(1)
        log.info('bot connecté : %s (guilde %s)', self.user, self.settings.discord_guild_id)
        if not self._synced:  # sync guild-scoped uniquement — jamais global
            await self.tree.sync(guild=self.guild)
            self._synced = True
            log.info('commandes enregistrées sur la guilde %s', self.settings.discord_guild_id)
        if self.qa:
            self.store.purge_qa_threads(self.settings.qa_history_retention_days)
            await self._join_anchored_threads()

    async def _join_anchored_threads(self) -> None:
        """Threads ouverts pendant une coupure : THREAD_CREATE n'est pas rejoué à la reconnexion."""
        guild = self.get_guild(int(self.settings.discord_guild_id))
        for thread in getattr(guild, 'threads', ()):
            if thread.me is None and self.store.discord_message_report(str(thread.id)) is not None:
                try:
                    await thread.join()
                except discord.HTTPException:
                    log.exception('impossible de rejoindre le thread %s', thread.id)

    async def on_thread_create(self, thread: discord.Thread) -> None:
        """Rejoint les threads ouverts sur une alerte : garantit la réception de leurs messages."""
        if not self.qa or self.store.discord_message_report(str(thread.id)) is None:
            return
        try:
            await thread.join()
        except discord.HTTPException:
            log.exception('impossible de rejoindre le thread %s', thread.id)

    async def on_message(self, message: discord.Message) -> None:
        if not self.qa or self.user is None:
            return
        msg = incoming_from_message(message)
        bot_id = str(self.user.id)
        if not qa_mod.is_candidate(msg, self.store, self.settings, bot_user_id=bot_id):
            return  # aucun appel Discord pour les messages qui ne nous concernent pas
        async with message.channel.typing():
            reply = await qa_mod.handle_thread_message(msg, self.store, self.settings, self.qa_model, bot_user_id=bot_id)
        for part in qa_mod.split_reply(reply or ''):
            try:
                await message.channel.send(part, allowed_mentions=discord.AllowedMentions.none())
            except discord.HTTPException:
                log.exception('réponse Q&A non postée (thread %s)', msg.channel_id)
                return


_THREAD_TYPES = frozenset({discord.ChannelType.public_thread, discord.ChannelType.private_thread,
                           discord.ChannelType.news_thread})


def incoming_from_message(message: discord.Message) -> qa_mod.IncomingMessage:
    return qa_mod.IncomingMessage(
        message_id=str(message.id),
        guild_id=str(message.guild.id) if message.guild else None,
        channel_id=str(message.channel.id),
        is_thread=getattr(message.channel, 'type', None) in _THREAD_TYPES,
        author_id=str(message.author.id),
        author_is_bot=bool(message.author.bot),
        is_webhook=message.webhook_id is not None,
        content=message.content or '',
    )


def _register(tree: app_commands.CommandTree) -> None:
    @tree.command(name='stats', description='Runs, tokens, santé des flux (24 h)')
    async def stats(interaction: discord.Interaction) -> None:
        await _serve(interaction, 'stats')

    @tree.command(name='cve', description='Détail KEV/EPSS/rapports d\'une CVE')
    @app_commands.describe(id='Identifiant CVE, ex. CVE-2026-1234', public=PUBLIC_HELP)
    async def cve(interaction: discord.Interaction, id: str, public: bool = False) -> None:
        await _serve(interaction, 'cve', {'id': id}, public=public)

    # Groupes ouverts à tous : Discord ne sait pas restreindre une sous-commande, donc pause/resume et
    # add/remove sont gardés côté handler (salon admin + MANAGE_GUILD, ce dernier fourni par Discord).
    group = app_commands.Group(name='feed', description='État, pause et reprise des flux')

    @group.command(name='list', description='Liste les flux et leur état')
    async def feed_list(interaction: discord.Interaction) -> None:
        await _serve(interaction, 'feed list')

    @group.command(name='pause', description='Suspend un flux (durée requise)')
    @app_commands.describe(name='Nom du flux', duration='Durée : 30m, 2h, 1d')
    async def feed_pause(interaction: discord.Interaction, name: str, duration: str) -> None:
        await _serve(interaction, 'feed pause', {'name': name, 'duration': duration})

    @group.command(name='resume', description='Reprend un flux en pause')
    @app_commands.describe(name='Nom du flux')
    async def feed_resume(interaction: discord.Interaction, name: str) -> None:
        await _serve(interaction, 'feed resume', {'name': name})

    tree.add_command(group)

    whitelist = app_commands.Group(name='whitelist', description='Whitelist techno (périmètre surveillé)')

    @whitelist.command(name='list', description='Affiche la whitelist techno')
    @app_commands.describe(public=PUBLIC_HELP)
    async def whitelist_list(interaction: discord.Interaction, public: bool = False) -> None:
        await _serve(interaction, 'whitelist list', public=public)

    @whitelist.command(name='add', description='Ajoute une techno (salon admin, Gérer le serveur)')
    @app_commands.describe(
        pattern='Techno, ex. FortiOS', kind='term : mot entier · prefix : préfixe vendeur (ex. forti)',
        aliases='Alias séparés par des virgules, ex. k8s,kube',
    )
    @app_commands.choices(kind=[app_commands.Choice(name=k, value=k) for k in ('term', 'prefix')])
    async def whitelist_add(
        interaction: discord.Interaction, pattern: app_commands.Range[str, 1, MAX_PATTERN_LEN],
        kind: str = 'term', aliases: app_commands.Range[str, 0, 400] = '',
    ) -> None:
        await _serve(interaction, 'whitelist add', {'pattern': pattern, 'kind': kind, 'aliases': aliases})

    @whitelist.command(name='remove', description='Retire une techno (salon admin, Gérer le serveur)')
    @app_commands.describe(pattern='Techno à retirer')
    async def whitelist_remove(
        interaction: discord.Interaction, pattern: app_commands.Range[str, 1, MAX_PATTERN_LEN],
    ) -> None:
        await _serve(interaction, 'whitelist remove', {'pattern': pattern})

    tree.add_command(whitelist)


def context_from_interaction(interaction: discord.Interaction, command: str, options: dict) -> CmdContext:
    user = interaction.user
    return CmdContext(
        command=command,
        options={k: str(v) for k, v in options.items()},
        interaction_id=str(interaction.id),
        guild_id=str(interaction.guild_id) if interaction.guild_id else None,
        channel_id=str(interaction.channel_id) if interaction.channel_id else None,
        user_id=str(user.id),
        # permissions calculées par Discord (payload) : sans intent GUILDS, user.guild_permissions est toujours vide
        is_manager=bool(interaction.guild_id and interaction.permissions.manage_guild),
    )


async def _serve(
    interaction: discord.Interaction, command: str, options: dict | None = None, *, public: bool = False,
) -> None:
    settings: Settings = interaction.client.settings
    store: Store = interaction.client.store
    options = dict(options or {})
    if public:
        options['public'] = True  # audité : la réponse a été diffusée au salon
    ctx = context_from_interaction(interaction, command, options)
    # defer AVANT le handler : il touche SQLite, donc il peut dépasser la fenêtre de 3 s de Discord.
    try:
        await interaction.response.defer(ephemeral=not public, thinking=True)
    except discord.HTTPException:  # redélivrance gateway : un autre traitement a déjà la main
        log.warning('interaction %s déjà acquittée (%s) : commande non rejouée', interaction.id, command)
        return
    reply = await handle(ctx, store, settings)
    if not reply.content:  # DM / autre guilde : silence total (un followup vide serait un 400)
        return
    try:
        await interaction.followup.send(
            _truncate(reply.content, CONTENT_MAX),  # 2000 unités : au-delà Discord renvoie 50035
            ephemeral=not public, allowed_mentions=discord.AllowedMentions.none(),
        )
    except discord.HTTPException:  # la commande a déjà pris effet : on ne la rejoue pas
        log.exception('followup %s échoué', command)


async def run_bot(settings: Settings, store: Store | None = None, *, unregister: bool = False) -> None:
    """Démarre le bot (bloquant). `unregister=True` : PUT la liste vide sur la guilde puis sort."""
    from . import metrics as M

    own_store = store is None
    store = store or Store(settings.db_path)
    client = None
    try:
        try:
            client = Bot(settings, store, qa=settings.qa_enabled and not unregister)
        except ValueError:  # modèle Q&A non construisible (clé Mistral absente…) : les slash commands restent
            log.exception('Q&A désactivé : modèle %s indisponible', settings.qa_model)
            client = Bot(settings, store, qa=False)
        if unregister:
            await client.login(settings.discord_bot_token)
            client.tree.clear_commands(guild=client.guild)
            await client.tree.sync(guild=client.guild)
            log.info('commandes supprimées de la guilde %s', settings.discord_guild_id)
        else:
            try:
                await client.start(settings.discord_bot_token)
            except discord.PrivilegedIntentsRequired:
                if not client.qa:
                    raise
                log.error("QA_ENABLED=true mais l'intent Message Content n'est pas activé dans le portail Discord "
                          '(Bot → Privileged Gateway Intents) : Q&A désactivé, slash commands seules')
                await client.close()
                client = Bot(settings, store, qa=False)
                await client.start(settings.discord_bot_token)
    finally:
        M.BOT_CONNECTED.set(0)
        if client is not None:
            await client.close()
        if own_store:
            store.close()
