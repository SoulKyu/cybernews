"""Bot Discord — slash commands (gateway, guild-scoped) et Q&A en thread (opt-in, voir qa.py).

Le handler est pur : `handle(CmdContext, Store, Settings) -> CmdReply`, aucun socket, donc
testable directement. Le client discord.py ne fait que traduire une interaction en CmdContext
et renvoyer la réponse en éphémère.

Choix : gateway (WSS) et non endpoint HTTP d'interactions → pas d'Ingress, pas de port public,
pas de vérification Ed25519. Les commandes sont enregistrées sur UNE guilde (sync instantané).
"""

import io
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Literal
from datetime import datetime, timedelta

import discord
from discord import app_commands

from .. import metrics as M
from ..intel.architecture import EXPOSURES, MAX_ALIASES, Architecture, Component, Layer
from ..config import FeedConfig, Settings
import httpx

from . import analyse as analyse_mod
from .. import feeds as feeds_mod
from . import qa as qa_mod
from .discord import CONTENT_MAX
from .discord_text import truncate
from ..errors import UserInputError
from ..models import mistral_responses
from ..bootstrap import load_architecture
from .limits import RateLimiter
from . import why as why_mod
from ..export.report import md_escape
from ..store import Store
from ..intel.watchlist import MIN_LEN, compile_rules, match_text, normalize

log = logging.getLogger('cybernews.bot')

# exigent canal admin + MANAGE_GUILD (vérifiés ici : Discord ne sait pas restreindre une sous-commande)
MUTATING = frozenset({'feed pause', 'feed resume', 'feed add', 'feed remove', 'whitelist add', 'whitelist remove',
                      'arch add', 'arch edit', 'arch remove', 'arch layer'})
MAX_PATTERN_LEN = 100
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


ReplyStatus = Literal['ok', 'denied', 'rate_limited', 'duplicate', 'bad_request', 'error', 'unknown']


@dataclass(frozen=True)
class CmdReply:
    content: str
    status: ReplyStatus = 'ok'
    file: tuple[str, bytes] | None = None  # (nom, contenu) : pièce jointe (export de la carte)
    long: bool = False  # réponse découpée en plusieurs messages au lieu d'être tronquée (/analyse)
    anchor: str | None = None  # contexte Q&A : un fil ouvert sous cette réponse, si elle est publique, obtient des réponses
    thread: str | None = None  # nom du fil : réponse publique = son premier paragraphe dans le salon, la suite dans ce fil


_limiter: RateLimiter | None = None  # module-level : sans ça, le premier _ensure_limiter hors test lève NameError


def _ensure_limiter(settings: Settings) -> RateLimiter:
    """Limiter process-wide, reconstruit si les réglages changent (recharge à chaud) :
    l'état de cooldown en cours est alors volontairement reparti de zéro — logué, pas silencieux."""
    global _limiter
    if (
        _limiter is None
        or _limiter.cooldown_s != settings.bot_command_cooldown_s
        or _limiter.per_minute != settings.bot_max_commands_per_min
    ):
        if _limiter is not None:
            log.warning('rate-limit: réglages changés, état de cooldown remis à zéro')
        _limiter = RateLimiter(settings.bot_command_cooldown_s, settings.bot_max_commands_per_min)
    return _limiter


def reset_rate_limit() -> None:
    """Tests : repartir d'un limiteur vierge."""
    global _limiter
    _limiter = None


async def handle(ctx: CmdContext, settings: Settings, store: Store) -> CmdReply:
    """Point d'entrée unique. Guards dans l'ordre : guilde → canal admin → MANAGE_GUILD →
    idempotence → rate-limit → commande. Toute interaction est auditée dans bot_commands."""

    def deny(content: str, status: ReplyStatus = 'denied', error: str | None = None) -> CmdReply:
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
        # 3. MANAGE_GUILD, vérifié par Discord côté serveur (jamais un filtre client) ; salon ouvert : l'accès au
        #    salon, réglé dans Discord, fait foi
        if not ctx.is_manager and not settings.discord_admin_channel_open:
            return deny('Permission `Gérer le serveur` requise.')

    error = None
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
        if not _ensure_limiter(settings).allow(ctx.user_id, time.monotonic()):
            reply = CmdReply('Trop de commandes — réessaie dans quelques secondes.', status='rate_limited')
        else:
            reply = await _dispatch(ctx, settings, store)
    except UserInputError as e:  # saisie invalide : le message est affichable tel quel
        reply = CmdReply(str(e), status='bad_request')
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

    M.BOT_COMMANDS.labels(ctx.command, reply.status).inc()
    store.bot_command_record(
        ctx.interaction_id, ctx.command, ctx.options,
        guild_id=ctx.guild_id, channel_id=ctx.channel_id, user_id=ctx.user_id,
        status=reply.status, error=error,
    )


async def _dispatch(ctx: CmdContext, settings: Settings, store: Store) -> CmdReply:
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
        case 'feed add':
            return await _feed_add(store, settings, ctx.options, ctx.user_id)
        case 'feed remove':
            return _feed_remove(store, settings, ctx.options.get('name', ''))
        case 'why':
            return await _why(store, settings, ctx.options.get('question', ''), ctx.user_id)
        case 'analyse':
            return await _analyse(settings, store, ctx.options.get('sujet', ''), ctx.user_id)
        case cmd if cmd.startswith('arch '):
            return _arch_dispatch(ctx, store, settings)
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
            log.warning('feed state: %s illisible en base (%r), ignoré', key, st.get(key))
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


def _all_feeds(settings: Settings, store: Store) -> list[FeedConfig]:
    """feeds.yaml peut être illisible : on dégrade en liste vide plutôt que 'Erreur interne'."""
    try:
        return feeds_mod.all_feeds(settings, store)
    except Exception:
        log.exception('feeds.yaml illisible')
        return []


def _feed_names(settings: Settings, store: Store) -> list[str]:
    return [f.name for f in _all_feeds(settings, store)]


def _feed_list(store: Store, settings: Settings) -> CmdReply:
    feeds = _all_feeds(settings, store)
    if not feeds:
        return CmdReply('Aucun flux configuré : ajoute-en un avec `/feed add`.', status='bad_request')
    lines = [f'**Flux** ({len(feeds)} sur {settings.feeds_max} au maximum)']
    for f in feeds:
        st = store.feed_state(f.name)
        state = _health(st) if st else 'jamais vu'
        lines.append(f'· `{md_escape(f.name)}` ({md_escape(f.category)}, {md_escape(feeds_mod.url_host(f.url))}) — {state}'
                     + ' · ajouté ici' * f.managed)
    return CmdReply('\n'.join(lines))


FEED_NAME = re.compile(r'[a-z0-9][a-z0-9-]{1,31}')
FEED_CATEGORIES = ('news', 'alertes')


async def _feed_add(store: Store, settings: Settings, o: dict[str, str], user_id: str) -> CmdReply:
    """Ajoute un flux après l'avoir relevé une fois. Ses articles déjà publiés sont marqués vus : seuls les suivants
    seront analysés (un flux neuf traité en entier a déjà produit 17 alertes et 100 sujets de digest d'un coup)."""
    name, url, category = o.get('name', '').strip(), o.get('url', '').strip().strip('<>'), o.get('category') or 'news'
    try:
        weight = float(o.get('weight') or 1.0)
    except ValueError:
        weight = -1.0
    existing = _all_feeds(settings, store)
    if not FEED_NAME.fullmatch(name):
        return CmdReply('Le nom du flux : 2 à 32 caractères, minuscules, chiffres et tirets (ex. `blog-secu`).', status='bad_request')
    if name in {f.name for f in existing}:
        return CmdReply(f'Un flux `{name}` existe déjà.', status='bad_request')
    if category not in FEED_CATEGORIES:
        return CmdReply(f'La catégorie est `{"` ou `".join(FEED_CATEGORIES)}`.', status='bad_request')
    if not 0.1 <= weight <= 3.0:
        return CmdReply('Le poids va de 0.1 à 3 (1 par défaut ; plus haut = ses articles passent devant).', status='bad_request')
    if same := next((f.name for f in existing if f.url.rstrip('/') == url.rstrip('/')), None):
        return CmdReply(f'Cette adresse est déjà celle du flux `{md_escape(same)}`.', status='bad_request')
    if len(existing) >= settings.feeds_max:
        return CmdReply(f'Le maximum de {settings.feeds_max} flux est atteint : retire-en un avec `/feed remove`.', status='bad_request')
    try:
        async with httpx.AsyncClient() as client:
            title, items = await feeds_mod.validate_feed(url, settings, client)
    except UserInputError as e:
        return CmdReply(f'Flux refusé : {e}', status='bad_request')
    store.feed_add(name, url, category, weight, user_id)
    store.mark_seen(name, [feeds_mod.item_hash(it) for it in items])
    newest = max((it.published_ts for it in items), default=0.0)
    last = f' Dernier article : {datetime.fromtimestamp(newest).astimezone():%Y-%m-%d}.' if newest else ''
    stale = ' ⚠️ Rien depuis plus de 90 jours : ce flux est peut-être abandonné.' if newest and time.time() - newest > 90 * 86400 else ''
    return CmdReply(
        f'✅ Flux `{name}` ajouté : « {md_escape(title)} » ({md_escape(feeds_mod.url_host(url))}), catégorie {category}, poids {weight:g}.\n'
        f'{len(items)} article(s) déjà publié(s) marqué(s) comme vus : seuls les prochains seront analysés.{last}{stale}\n'
        f'Premier relevé au prochain cycle (toutes les {settings.poll_interval_s // 60} min). `/feed remove {name}` pour le retirer.')


def _feed_remove(store: Store, settings: Settings, name: str) -> CmdReply:
    name = name.strip()
    if store.feed_remove(name):
        return CmdReply(f'🗑 Flux `{md_escape(name)}` retiré. Ce qui est déjà en file pour le digest sera encore publié.')
    if name in _feed_names(settings, store):
        return CmdReply(f'`{md_escape(name)}` vient de la configuration du déploiement, pas de `/feed add` : je ne peux pas le retirer. '
                        f'`/feed pause {md_escape(name)} 30d` le suspend.', status='bad_request')
    return CmdReply(f'Flux inconnu : `{md_escape(name)}`.', status='bad_request')


def _feed_pause(store: Store, settings: Settings, name: str, duration: str) -> CmdReply:
    name = name.strip()
    if name not in _feed_names(settings, store):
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
    if name not in _feed_names(settings, store):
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



async def _why(store: Store, settings: Settings, question: str, user_id: str = '') -> CmdReply:

    if not settings.why_enabled:
        return CmdReply('`/why` est désactivé (`WHY_ENABLED=false`).', status='bad_request')
    question = question.strip()
    if not question:
        return CmdReply('Pose une question, ex. : `/why pourquoi pas d\'alerte sur CVE-2026-1234 ?`', status='bad_request')
    if (wait := why_mod.cooldown_left(user_id, settings.why_cooldown_s)) > 0:
        return CmdReply(f'`/why` coûte un appel au modèle : réessaie dans {wait:.0f} s.', status='rate_limited')
    text, status = await why_mod.answer(question, store, settings)
    M.WHY_QUESTIONS.labels(status).inc()
    return CmdReply(text)


async def _analyse(settings: Settings, store: Store, subject: str, user_id: str = '') -> CmdReply:
    if not settings.analyse_enabled:
        return CmdReply('`/analyse` est désactivé (`ANALYSE_ENABLED=false`).', status='bad_request')
    if analyse_mod.parse_subject(subject) is None:
        return CmdReply((await analyse_mod.analyse(settings, store, subject))[0], status='bad_request')
    if analyse_mod.RUNNING.locked():
        return CmdReply('Une analyse est déjà en cours : réessaie dans quelques minutes.', status='rate_limited')
    if (wait := why_mod.cooldown_left(f'analyse:{user_id}', settings.analyse_cooldown_s)) > 0:
        return CmdReply(f'`/analyse` mobilise le modèle le plus lourd : réessaie dans {wait:.0f} s.', status='rate_limited')
    async with analyse_mod.RUNNING:
        text, status, context = await analyse_mod.analyse(settings, store, subject)
    return CmdReply(text, status=status, long=status == 'ok', anchor=str(context) if context else None,
                    thread=f'Analyse · {" ".join(subject.split())}'[:100] if status == 'ok' else None)


# --- carte d'architecture (/arch) ----------------------------------------------------------------------------

_LAYER_ID_RE = re.compile(r'^[a-z0-9][a-z0-9-]{0,39}$')
_TRUE = frozenset({'true', 'oui', 'yes', '1', 'on'})
_FALSE = frozenset({'false', 'non', 'no', '0', 'off'})


def _split_aliases(raw: str) -> list[str]:
    return [a.strip() for a in raw.split(',') if a.strip()]


def _arch_disabled() -> CmdReply:
    return CmdReply("Carte d'architecture désactivée (`ARCHITECTURE_ENABLED=false`).", status='bad_request')


def _arch_current(store: Store, settings: Settings) -> Architecture | None:

    return load_architecture(settings, store)


def _resolve_layer(store: Store, text: str) -> str | None:
    """Identifiant de couche : id exact, puis libellé exact, puis libellé normalisé s'il est sans ambiguïté."""
    layers = store.arch_layers()
    key = text.strip().lower()
    for layer in layers:
        if key == layer['id']:
            return layer['id']
    for layer in layers:
        if key == layer['label'].strip().lower():
            return layer['id']
    loose = [layer['id'] for layer in layers if normalize(layer['label']) == normalize(text) and normalize(text)]
    return loose[0] if len(loose) == 1 else None


def _layer_ids(store: Store) -> str:
    return ', '.join(f'`{layer["id"]}`' for layer in store.arch_layers())


def _check_names(name: str, aliases: list[str]) -> tuple[list[str], str | None]:
    """(avertissements, erreur) — mêmes règles que la whitelist : 3 caractères min, pas d'identifiant CVE."""
    if not name or len(name) > MAX_PATTERN_LEN or any(len(a) > MAX_PATTERN_LEN for a in aliases):
        return [], f'Nom requis, {MAX_PATTERN_LEN} caractères max.'
    if len(aliases) > MAX_ALIASES:
        return [], f'{MAX_ALIASES} alias max.'
    rules, warnings = compile_rules([{'pattern': name, 'kind': 'term', 'aliases': aliases}], max_entries=1)
    if not rules:
        return [], 'Refusé : ' + md_escape('; '.join(warnings) or 'nom inutilisable')
    return warnings, None


def _arch_dispatch(ctx: CmdContext, store: Store, settings: Settings) -> CmdReply:
    if not settings.architecture_enabled:
        return _arch_disabled()
    if _arch_current(store, settings) is None:  # charge aussi la graine : les écritures ont besoin des couches
        return CmdReply("Carte vide : aucune couche (`ARCHITECTURE_CONFIG` absent ?).", status='bad_request')
    o = ctx.options
    match ctx.command:
        case 'arch list':
            return _arch_list(store, settings, o.get('layer', ''))
        case 'arch show':
            return _arch_show(store, settings, o.get('component', ''))
        case 'arch test':
            return _arch_test(store, settings, o.get('text', ''))
        case 'arch export':
            return _arch_export(store, settings)
        case 'arch add':
            return _arch_add(store, settings, o.get('layer', ''), o.get('name', '').strip(),
                             _split_aliases(o.get('aliases', '')), ctx.user_id)
        case 'arch edit':
            return _arch_edit(store, o)
        case 'arch remove':
            return _arch_remove(store, o.get('component', ''))
        case 'arch layer':
            return _arch_layer(store, o.get('layer', '').strip(), o.get('action', ''), o.get('value', '').strip())
    return CmdReply('Commande inconnue.', status='unknown')


def _arch_list(store: Store, settings: Settings, layer: str) -> CmdReply:
    arch = _arch_current(store, settings)
    if arch is None:
        return CmdReply("Carte vide : aucune couche (`ARCHITECTURE_CONFIG` absent ?).", status='bad_request')
    if layer.strip():
        lid = _resolve_layer(store, layer)
        if lid is None:
            return CmdReply(f'Couche inconnue. Couches : {_layer_ids(store)}.', status='bad_request')
        lay = arch.layers[lid]
        comps = [c.name for c in arch.components if c.layer == lid]
        deps = ', '.join(f'`{d}`' for d in lay.depends_on) or 'aucune'
        head = (f'**{md_escape(lay.label)}** (`{lid}`) · {lay.exposure}{" · transversale" if lay.transversal else ""}'
                f' · dépend de : {deps} · {lay.dependents} couche(s) en dépendent')
        body = ', '.join(md_escape(c) for c in comps) or '_aucun composant_'
        return CmdReply(f'{head}\n{body}')
    lines = [f"**Carte d'architecture** — {len(arch.components)} composants, {len(arch.layers)} couches"]
    for lay in arch.layers.values():
        n = sum(1 for c in arch.components if c.layer == lay.id)
        flags = lay.exposure + (' · transversale' if lay.transversal else '')
        lines.append(f'· **{md_escape(lay.label)}** (`{lay.id}`) · {flags} · rayon {lay.dependents} · {n} composant(s)')
    lines.append('Détail : `/arch list <couche>`')
    return CmdReply('\n'.join(lines))


def _find_component(arch: Architecture, name: str) -> Component | None:
    want = normalize(name)
    for c in arch.components:
        if normalize(c.name) == want or want in {normalize(a) for a in c.aliases}:
            return c
    return None


def _scenario_lines(arch: Architecture, layer: Layer) -> list[str]:
    return [f'· {label} → **{a.priority}** sous {md_escape(a.fix_within)} ({md_escape(a.reason)})'
            for label, a in arch.scenarios(layer).items()]


def _arch_show(store: Store, settings: Settings, name: str) -> CmdReply:
    arch = _arch_current(store, settings)
    comp = _find_component(arch, name) if arch is not None else None
    if comp is None:
        return CmdReply(f'`{md_escape(name.strip()[:MAX_PATTERN_LEN])}` introuvable dans la carte.', status='bad_request')
    layer = arch.layers[comp.layer]
    aliases = ', '.join(md_escape(a) for a in comp.aliases) or 'aucun'
    origin = 'graine' if comp.source == 'seed' else 'ajout du bot'
    lines = [f'**{md_escape(comp.name)}** · {md_escape(layer.label)} (`{layer.id}`, {layer.exposure}) · {origin}',
             f'Alias : {aliases}', 'Priorité selon la gravité :']
    return CmdReply('\n'.join(lines + _scenario_lines(arch, layer)))


def _arch_test(store: Store, settings: Settings, text: str) -> CmdReply:
    text = text.strip()[:500]
    arch = _arch_current(store, settings)
    if arch is None:
        return CmdReply('Carte vide.', status='bad_request')
    tags = match_text(text, arch.rules)
    layer = arch.dominant_layer(arch.components_for(tags))
    if layer is None:
        return CmdReply('Aucun composant de la carte ne correspond : hors carte (bas du digest ; alerte immédiate '
                        'seulement si exploitation active).')
    head = f'🎯 {", ".join(md_escape(t) for t in tags)} · couche **{md_escape(layer.label)}** ({layer.exposure})'
    return CmdReply('\n'.join([head, *_scenario_lines(arch, layer)]))


def _arch_export(store: Store, settings: Settings) -> CmdReply:
    arch = _arch_current(store, settings)
    if arch is None:
        return CmdReply('Carte vide.', status='bad_request')
    return CmdReply(f'Carte courante ({len(arch.components)} composants) : à versionner dans Git.',
                    file=('architecture.yaml', arch.to_yaml().encode()))


def _arch_add(store: Store, settings: Settings, layer: str, name: str, aliases: list[str], user_id: str) -> CmdReply:
    lid = _resolve_layer(store, layer)
    if lid is None:
        return CmdReply(f'Couche inconnue. Couches : {_layer_ids(store)}.', status='bad_request')
    warnings, error = _check_names(name, aliases)
    if error:
        return CmdReply(error, status='bad_request')
    if len(store.arch_components(include_disabled=True)) >= settings.architecture_max_components:
        return CmdReply(f'Carte pleine ({settings.architecture_max_components} composants max).', status='bad_request')
    kept = [a for a in aliases if len(normalize(a)) >= MIN_LEN]
    match store.arch_component_add(name, lid, kept, f'discord:{user_id}'):
        case 'exists':
            return CmdReply(f'`{md_escape(name)}` est déjà dans la carte.', status='bad_request')
        case 'no_layer':
            return CmdReply('Couche inconnue.', status='bad_request')
        case 'revived':
            head = f'♻️ réactivé : `{md_escape(name)}` → `{lid}`'
        case _:
            head = f'🧩 ajouté : `{md_escape(name)}` → `{lid}`'
    return CmdReply('\n'.join([head, *(f'⚠️ {md_escape(w)}' for w in warnings)]))


def _arch_edit(store: Store, o: dict) -> CmdReply:
    name = o.get('component', '').strip()
    new_name = o.get('new_name', '').strip()
    layer = o.get('layer', '').strip()
    add_aliases, remove_aliases = _split_aliases(o.get('add_aliases', '')), _split_aliases(o.get('remove_aliases', ''))
    if not (new_name or layer or add_aliases or remove_aliases):
        return CmdReply('Rien à modifier : précise `new_name`, `layer`, `add_aliases` ou `remove_aliases`.',
                        status='bad_request')
    lid = None
    if layer:
        lid = _resolve_layer(store, layer)
        if lid is None:
            return CmdReply(f'Couche inconnue. Couches : {_layer_ids(store)}.', status='bad_request')
    warnings, error = _check_names(new_name or name, add_aliases)
    if error:
        return CmdReply(error, status='bad_request')
    add_aliases = [a for a in add_aliases if len(normalize(a)) >= MIN_LEN]
    match store.arch_component_edit(name, new_name=new_name or None, layer=lid,
                                    add_aliases=add_aliases, remove_aliases=remove_aliases):
        case 'missing':
            return CmdReply(f'`{md_escape(name[:MAX_PATTERN_LEN])}` introuvable dans la carte.', status='bad_request')
        case 'exists':
            return CmdReply(f'`{md_escape(new_name)}` existe déjà dans la carte.', status='bad_request')
        case 'no_layer':
            return CmdReply('Couche inconnue.', status='bad_request')
        case 'too_many_aliases':
            return CmdReply(f'{MAX_ALIASES} alias max par composant : retire-en avec `remove_aliases`.',
                            status='bad_request')
    return CmdReply('\n'.join([f'✏️ modifié : `{md_escape(new_name or name)}`', *(f'⚠️ {md_escape(w)}' for w in warnings)]))


def _arch_remove(store: Store, name: str) -> CmdReply:
    shown = md_escape(name.strip()[:MAX_PATTERN_LEN])
    match store.arch_component_remove(name):
        case 'deleted':
            return CmdReply(f'🗑️ supprimé : `{shown}`')
        case 'disabled':
            return CmdReply(f'🗑️ désactivé : `{shown}` (composant de la graine : il ne reviendra pas au redémarrage, '
                            '`/arch add` le réactive).')
    return CmdReply(f'`{shown}` introuvable dans la carte.', status='bad_request')


def _arch_layer(store: Store, layer: str, action: str, value: str) -> CmdReply:
    if action == 'create':
        if not _LAYER_ID_RE.match(layer) or not value:
            return CmdReply('Création : `layer` = identifiant (a-z, 0-9, tirets), `value` = libellé.', status='bad_request')
        if store.arch_layer_add(layer, value[:MAX_PATTERN_LEN], 'internal') == 'exists':
            return CmdReply(f'La couche `{layer}` existe déjà.', status='bad_request')
        return CmdReply(f'🆕 couche créée : `{layer}` ({md_escape(value[:MAX_PATTERN_LEN])}, internal). '
                        'Règle son exposition avec `exposure`.')
    lid = _resolve_layer(store, layer)
    if lid is None:
        return CmdReply(f'Couche inconnue. Couches : {_layer_ids(store)}.', status='bad_request')
    match action:
        case 'exposure':
            if value not in EXPOSURES:
                return CmdReply(f'Exposition attendue : {", ".join(f"`{e}`" for e in EXPOSURES)}.', status='bad_request')
            store.arch_layer_set(lid, exposure=value)
            return CmdReply(f'✏️ `{lid}` : exposition {value}')
        case 'transversal':
            flag = value.lower() in _TRUE
            if not flag and value.lower() not in _FALSE:
                return CmdReply('Valeur attendue : `true` ou `false`.', status='bad_request')
            store.arch_layer_set(lid, transversal=flag)
            return CmdReply(f'✏️ `{lid}` : transversale = {"oui" if flag else "non"}')
        case 'depends_on' | 'not_depends_on':
            target = _resolve_layer(store, value)
            if target is None:
                return CmdReply(f'Couche cible inconnue. Couches : {_layer_ids(store)}.', status='bad_request')
            result = store.arch_dep_set(lid, target, action == 'depends_on')
            if result == 'cycle':
                return CmdReply(f'Refusé : `{lid}` → `{target}` créerait une dépendance circulaire.', status='bad_request')
            verb = 'dépend de' if action == 'depends_on' else 'ne dépend plus de'
            return CmdReply(f'✏️ `{lid}` {verb} `{target}`')
    return CmdReply('Action attendue : `exposure`, `transversal`, `depends_on`, `not_depends_on` ou `create`.',
                    status='bad_request')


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

    async def on_interaction(self, interaction: discord.Interaction) -> None:
        # sans cette ligne, une interaction ignorée (autre guilde) ou jamais livrée par Discord ne laisse aucune trace
        data = interaction.data or {}
        log.info('interaction %s reçue : %s %s (guilde %s)', interaction.id, interaction.type.name,
                 data.get('name') or data.get('custom_id'), interaction.guild_id)

    async def on_ready(self) -> None:
    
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
        msg = incoming_from_message(message, self.user.id)
        bot_id = str(self.user.id)
        if not qa_mod.is_candidate(msg, self.store, self.settings, bot_user_id=bot_id):
            return  # aucun appel Discord pour les messages qui ne nous concernent pas
        async with message.channel.typing():
            reply = await qa_mod.handle_thread_message(msg, self.store, self.settings, self.qa_model, bot_user_id=bot_id)
        text, query = qa_mod.split_proposal(reply or '') if self.settings.search_url else (reply or '', None)
        try:
            for part in qa_mod.split_reply(text):
                await message.channel.send(part, allowed_mentions=discord.AllowedMentions.none())
            if query:
                offer = SearchOffer(self, thread_id=msg.channel_id, author_id=message.author.id, query=query)
                offer.message = await message.channel.send(offer.text('Je peux chercher sur le web'), view=offer,
                                                           allowed_mentions=discord.AllowedMentions.none())
        except discord.HTTPException:
            log.exception('réponse Q&A non postée (thread %s)', msg.channel_id)


class SearchOffer(discord.ui.View):
    """Recherche web proposée sous une réponse : seul l'auteur de la question peut la lancer, une fois, pendant 5 minutes.
    La requête exécutée est celle affichée. Une autre instance sur le même token ne connaît pas cette vue : elle ignore le clic.
    shortcut: l'état vit en mémoire, un redémarrage du pod laisse des boutons inertes ; vue persistante si ça gêne."""

    def __init__(self, bot: 'Bot', *, thread_id: str, author_id: int, query: str) -> None:
        super().__init__(timeout=300)
        self.bot, self.thread_id, self.author_id, self.query = bot, thread_id, author_id, query
        self.message: discord.Message | None = None

    def text(self, lead: str) -> str:
        return f'🔎 {lead} : « {discord.utils.escape_markdown(self.query)} »'

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if str(interaction.guild_id) != str(self.bot.settings.discord_guild_id):
            return False
        if interaction.user.id != self.author_id:
            await interaction.response.send_message('Seul l\'auteur de la question peut lancer cette recherche.', ephemeral=True)
            return False
        return True

    @discord.ui.button(label='Chercher', style=discord.ButtonStyle.primary)
    async def search(self, interaction: discord.Interaction, _button: discord.ui.Button) -> None:
        self.stop()
        await interaction.response.edit_message(content=self.text('Recherche web lancée'), view=None)
        async with interaction.channel.typing():
            reply = await qa_mod.answer_with_search(self.thread_id, self.query, str(interaction.user.id), self.bot.store,
                                                    self.bot.settings, self.bot.qa_model)
        try:
            for part in qa_mod.split_reply(reply):
                await interaction.channel.send(part, allowed_mentions=discord.AllowedMentions.none(), suppress_embeds=True)
        except discord.HTTPException:
            log.exception('réponse après recherche non postée (thread %s)', self.thread_id)

    @discord.ui.button(label='Non merci', style=discord.ButtonStyle.secondary)
    async def decline(self, interaction: discord.Interaction, _button: discord.ui.Button) -> None:
        self.stop()
        await interaction.response.edit_message(content=self.text('Recherche web non lancée'), view=None)

    async def on_timeout(self) -> None:
        if self.message is not None:
            try:
                await self.message.edit(content=self.text('Proposition de recherche expirée'), view=None)
            except discord.HTTPException:
                pass


_THREAD_TYPES = frozenset({discord.ChannelType.public_thread, discord.ChannelType.private_thread,
                           discord.ChannelType.news_thread})


def incoming_from_message(message: discord.Message, bot_id: int) -> qa_mod.IncomingMessage:
    # `mentions` : @bot dans le texte, ou réponse à l'un de ses messages avec notification. Le rôle créé par Discord pour
    # le bot porte son nom et sort dans la même liste de suggestions : le mentionner, c'est s'adresser au bot.
    mentions_bot = any(u.id == bot_id for u in message.mentions) or any(
        getattr(r.tags, 'bot_id', None) == bot_id for r in message.role_mentions)
    return qa_mod.IncomingMessage(
        mentions_bot=mentions_bot,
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
    group = app_commands.Group(name='feed', description='Flux suivis : état, ajout, retrait, pause')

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

    @group.command(name='add', description='Ajoute un flux RSS ou Atom après l\'avoir vérifié (salon admin)')
    @app_commands.describe(name='Nom court : minuscules, chiffres, tirets (ex. blog-secu)', url='Adresse https du flux RSS ou Atom',
                           category='alertes : avis de sécurité · news : actualité (défaut)',
                           weight='Poids dans le tri, 0.1 à 3 (défaut 1 ; plus haut = ses articles passent devant)')
    @app_commands.choices(category=[app_commands.Choice(name=c, value=c) for c in FEED_CATEGORIES])
    async def feed_add(interaction: discord.Interaction, name: app_commands.Range[str, 2, 32], url: app_commands.Range[str, 12, 300],
                       category: str = 'news', weight: app_commands.Range[float, 0.1, 3.0] = 1.0) -> None:
        await _serve(interaction, 'feed add', {'name': name, 'url': url, 'category': category, 'weight': weight})

    @group.command(name='remove', description='Retire un flux ajouté par /feed add (salon admin)')
    @app_commands.describe(name='Nom du flux')
    async def feed_remove(interaction: discord.Interaction, name: str) -> None:
        await _serve(interaction, 'feed remove', {'name': name})

    tree.add_command(group)

    whitelist = app_commands.Group(name='whitelist', description='Whitelist techno (périmètre surveillé)')

    @whitelist.command(name='list', description='Affiche la whitelist techno')
    @app_commands.describe(public=PUBLIC_HELP)
    async def whitelist_list(interaction: discord.Interaction, public: bool = False) -> None:
        await _serve(interaction, 'whitelist list', public=public)

    @whitelist.command(name='add', description='Ajoute une techno (salon admin)')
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

    @whitelist.command(name='remove', description='Retire une techno (salon admin)')
    @app_commands.describe(pattern='Techno à retirer')
    async def whitelist_remove(
        interaction: discord.Interaction, pattern: app_commands.Range[str, 1, MAX_PATTERN_LEN],
    ) -> None:
        await _serve(interaction, 'whitelist remove', {'pattern': pattern})

    tree.add_command(whitelist)

    @tree.command(name='why', description='Pourquoi cette CVE a-t-elle été alertée, mise en file ou ignorée ?')
    @app_commands.describe(question='Question libre sur les décisions de tri', public=PUBLIC_HELP)
    async def why(interaction: discord.Interaction, question: app_commands.Range[str, 1, 500],
                  public: bool = False) -> None:
        await _serve(interaction, 'why', {'question': question}, public=public)

    @tree.command(name='analyse', description='Recherche et explication approfondie d\'une CVE, d\'un avis ou d\'un lien (quelques minutes)')
    @app_commands.describe(sujet='CVE-2026-1234, GHSA-…, CERTFR-…, un surnom (Java4Shell) ou un lien https',
                           public='Visible de tout le salon, avec questions possibles en fil (défaut). False : visible par toi seul')
    async def analyse(interaction: discord.Interaction, sujet: app_commands.Range[str, 2, 300], public: bool = True) -> None:
        await _serve(interaction, 'analyse', {'sujet': sujet}, public=public)

    arch = app_commands.Group(name='arch', description="Carte d'architecture par couches (périmètre et priorités)")

    @arch.command(name='list', description='Couches et composants de la carte')
    @app_commands.describe(layer='Couche à détailler (id ou libellé) ; vide = résumé', public=PUBLIC_HELP)
    async def arch_list(interaction: discord.Interaction, layer: str = '', public: bool = False) -> None:
        await _serve(interaction, 'arch list', {'layer': layer}, public=public)

    @arch.command(name='show', description="Détail d'un composant et priorité selon la gravité")
    @app_commands.describe(component='Composant (nom ou alias)', public=PUBLIC_HELP)
    async def arch_show(interaction: discord.Interaction, component: app_commands.Range[str, 1, MAX_PATTERN_LEN],
                        public: bool = False) -> None:
        await _serve(interaction, 'arch show', {'component': component}, public=public)

    @arch.command(name='test', description='Que donnerait ce titre ou cette CVE avec la carte ?')
    @app_commands.describe(text='Titre ou texte à tester', public=PUBLIC_HELP)
    async def arch_test(interaction: discord.Interaction, text: app_commands.Range[str, 1, 500],
                        public: bool = False) -> None:
        await _serve(interaction, 'arch test', {'text': text}, public=public)

    @arch.command(name='export', description='Exporte la carte courante en YAML (à versionner dans Git)')
    async def arch_export(interaction: discord.Interaction) -> None:
        await _serve(interaction, 'arch export')

    @arch.command(name='add', description='Ajoute un composant (salon admin)')
    @app_commands.describe(layer='Couche (id ou libellé)', name='Nom du composant', aliases='Alias séparés par des virgules')
    async def arch_add(interaction: discord.Interaction, layer: str, name: app_commands.Range[str, 1, MAX_PATTERN_LEN],
                       aliases: app_commands.Range[str, 0, 400] = '') -> None:
        await _serve(interaction, 'arch add', {'layer': layer, 'name': name, 'aliases': aliases})

    @arch.command(name='edit', description='Renomme, déplace ou ajuste les alias (salon admin)')
    @app_commands.describe(component='Composant à modifier', new_name='Nouveau nom', layer='Nouvelle couche',
                           add_aliases='Alias à ajouter (virgules)', remove_aliases='Alias à retirer (virgules)')
    async def arch_edit(interaction: discord.Interaction, component: app_commands.Range[str, 1, MAX_PATTERN_LEN],
                        new_name: app_commands.Range[str, 0, MAX_PATTERN_LEN] = '', layer: str = '',
                        add_aliases: app_commands.Range[str, 0, 400] = '',
                        remove_aliases: app_commands.Range[str, 0, 400] = '') -> None:
        await _serve(interaction, 'arch edit', {'component': component, 'new_name': new_name, 'layer': layer,
                                                'add_aliases': add_aliases, 'remove_aliases': remove_aliases})

    @arch.command(name='remove', description='Supprime ou désactive un composant (salon admin)')
    @app_commands.describe(component='Composant à retirer')
    async def arch_remove(interaction: discord.Interaction, component: app_commands.Range[str, 1, MAX_PATTERN_LEN]) -> None:
        await _serve(interaction, 'arch remove', {'component': component})

    @arch.command(name='layer', description='Modifie une couche : exposition, dépendances, création (salon admin)')
    @app_commands.describe(layer='Couche (id ou libellé ; nouvel id pour create)', action='Action',
                           value='Valeur : exposition, true/false, couche cible ou libellé (create)')
    @app_commands.choices(action=[app_commands.Choice(name=a, value=a) for a in
                                  ('exposure', 'transversal', 'depends_on', 'not_depends_on', 'create')])
    async def arch_layer(interaction: discord.Interaction, layer: str, action: str,
                         value: app_commands.Range[str, 1, MAX_PATTERN_LEN]) -> None:
        await _serve(interaction, 'arch layer', {'layer': layer, 'action': action, 'value': value})

    tree.add_command(arch)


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
    # Autre guilde ou DM : ne rien acquitter. Une autre instance peut partager le token et servir cette guilde ;
    # un defer ici lui prendrait l'interaction, qui resterait sans réponse.
    if str(interaction.guild_id) != str(settings.discord_guild_id):
        return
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
    reply = await handle(ctx, settings, store)
    if not reply.content:  # DM / autre guilde : silence total (un followup vide serait un 400)
        return
    try:
        extra = {'file': discord.File(io.BytesIO(reply.file[1]), filename=reply.file[0])} if reply.file else {}
        # 2000 unités par message : au-delà Discord renvoie 50035. Une réponse longue part en plusieurs messages.
        quiet = {'allowed_mentions': discord.AllowedMentions.none(), **({'suppress_embeds': True} if reply.long else {})}
        await _post_with_thread(interaction, reply, public=public, quiet=quiet, extra=extra)
    except discord.HTTPException:  # la commande a déjà pris effet : on ne la rejoue pas
        log.exception('followup %s échoué', command)


async def _post_with_thread(interaction: discord.Interaction, reply: CmdReply, *, public: bool, quiet: dict,
                            extra: dict) -> None:
    """Envoie la réponse : premier paragraphe dans le salon puis fil ouvert dessous si reply.thread demandé,
    sinon les messages directement. Un fil refusé (permission, commande lancée dans un fil) retombe dans le salon.
    Ancre les ids envoyés pour le Q&A en fil quand reply.anchor est posé."""
    settings: Settings = interaction.client.settings
    store: Store = interaction.client.store
    answers = bool(reply.anchor and public and settings.qa_enabled)  # un message visible de toi seul ne peut pas porter de fil
    ask = '\n-# 🧵 une question ? pose-la ici en mentionnant le bot'
    sent, rest = [], reply.content
    if reply.thread and public:  # le premier paragraphe dans le salon, la suite dans un fil ouvert dessous par le bot
        head, _, tail = reply.content.partition('\n\n**')
        first = await interaction.followup.send(truncate(f'🔎 **{md_escape(reply.thread)}**\n{head}', CONTENT_MAX), **quiet)
        sent, rest = [first], f'**{tail}' if tail else ''
        try:
            await interaction.client.http.start_thread_with_message(interaction.channel_id, first.id, name=reply.thread,
                                                                    auto_archive_duration=1440)
            thread = interaction.client.get_partial_messageable(first.id, type=discord.ChannelType.public_thread)
            for part in qa_mod.split_reply(rest + ask * answers):
                await thread.send(part, **quiet)
            rest = ''
        except (discord.HTTPException, AttributeError):  # fil refusé : tout reste dans le salon
            log.warning('fil non créé sous la réponse à %s : la suite reste dans le salon', reply.status)
            ask = '\n-# 🧵 une question ? ouvre un fil sous ce message et mentionne le bot'
    if rest:
        content = rest + ask * answers
        parts = qa_mod.split_reply(content) if reply.long else [truncate(content, CONTENT_MAX)]
        sent += [await interaction.followup.send(part, ephemeral=not public, **(extra if n == 0 else {}), **quiet)
                 for n, part in enumerate(parts)]
    if answers:  # un fil ouvert sur un message porte son id : chaque message de la réponse mène au même contexte
        try:
            store.discord_messages_save([m.id for m in sent if getattr(m, 'id', None)], reply.anchor, 'analyse')
        except Exception:  # la réponse est partie : seul le Q&A en fil est perdu
            log.exception('analyse non ancrée pour le Q&A en fil')


async def run_bot(settings: Settings, store: Store | None = None, *, unregister: bool = False) -> None:
    """Démarre le bot (bloquant). `unregister=True` : PUT la liste vide sur la guilde puis sort."""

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
