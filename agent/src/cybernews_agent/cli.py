import asyncio
import logging

import httpx
import typer

from .config import load_feeds, load_settings
from .discord import notify_canary
from .pipeline import run_once
from .store import Store
from .watcher import watch as watch_loop  # sinon la commande Typer `watch` ci-dessous masque cette fonction
from .watchlist import compile_rules, match_text, normalize

app = typer.Typer(help='Cybernews CTI watcher (pydantic-ai + Mistral Responses API)')
watch_app = typer.Typer(help='Boucle de veille (sans sous-commande) ; sous-commandes : whitelist technos')
app.add_typer(watch_app, name='watch')


def _configure_logging() -> None:
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    # httpx INFO logs full request URLs — the Discord webhook URL contains the secret token
    logging.getLogger('httpx').setLevel(logging.WARNING)
    logging.getLogger('discord').setLevel(logging.WARNING)  # le bot est bavard en INFO (payloads)


@app.command()
def run(feed: str | None = typer.Option(None, help='Only this feed (default: all)')) -> None:
    """One-shot pass over the feeds; writes reports and notifies Discord."""
    _configure_logging()
    settings = load_settings()
    feeds = load_feeds(settings.feeds_config)
    if feed:
        names = {f.name for f in feeds}
        if feed not in names:
            raise typer.BadParameter(f'unknown feed {feed!r}; known: {sorted(names)}')
        feeds = [f for f in feeds if f.name == feed]
    reports = asyncio.run(run_once(settings, feeds=feeds))
    for report, path in reports:
        typer.echo(f'report: {report.feed_name} -> {path}')
    typer.echo(f'{len(reports)} report(s)')


@watch_app.callback(invoke_without_command=True)
def watch(
    ctx: typer.Context,
    max_cycles: int | None = typer.Option(None, help='Stop after N cycles (testing); default: loop forever'),
) -> None:
    """Watch loop: poll feeds every POLL_INTERVAL_S and process new items (K8s watcher mode).

    Sans sous-commande = boucle de veille ; `watch add|list|remove|test` = whitelist technos (PR-A).
    """
    if ctx.invoked_subcommand is not None:
        return
    _configure_logging()
    settings = load_settings()
    asyncio.run(watch_loop(settings, max_cycles=max_cycles))


# ---------- PR-A : whitelist technos (local, sans bot) ----------


@watch_app.command('add')
def watch_add(
    pattern: str = typer.Argument(..., help='Techno, ex. Kubernetes ou forti (prefix vendeur)'),
    kind: str = typer.Option('term', help='term (frontières des deux côtés) | prefix (vendeur)'),
    alias: list[str] = typer.Option([], '--alias', help='Alias (répétable), ex. --alias k8s'),
    by: str = typer.Option('', '--by', help='Auteur de l’ajout (audit)'),
) -> None:
    """Ajoute une techno à la whitelist (store local)."""
    rules, warnings = compile_rules([{'pattern': pattern, 'kind': kind, 'aliases': alias}], max_entries=10**6)
    for w in warnings:
        typer.echo(f'⚠️  {w}', err=True)
    if not rules:
        raise typer.BadParameter(f'pattern {pattern!r} inutilisable (trop court après normalisation)')
    store = Store(load_settings().db_path)
    try:
        if not store.watchlist_add(pattern, kind=kind, aliases=alias, added_by=by, source='bot'):
            typer.echo(f'{pattern!r} existe déjà (même normalisation {rules[0].norm!r})', err=True)
            raise typer.Exit(code=1)
        typer.echo(f'✅ ajouté : {pattern!r} ({kind})' + (f' alias {alias}' if alias else ''))
    finally:
        store.close()


@watch_app.command('list')
def watch_list() -> None:
    """Liste les entrées de la whitelist."""
    store = Store(load_settings().db_path)
    try:
        rows = store.watchlist_all()
    finally:
        store.close()
    if not rows:
        typer.echo('whitelist vide')
        return
    typer.echo(f'{"ID":>4}  {"PATTERN":<24} {"KIND":<7} {"ALIASES":<16} {"HITS":>5}  SOURCE  ADDED_BY')
    for r in rows:
        typer.echo(f'{r["id"]:>4}  {r["pattern"][:24]:<24} {r["kind"]:<7} {",".join(r["aliases"])[:16]:<16} '
                   f'{r["hits"]:>5}  {r["source"]:<6}  {r["added_by"]}')
    typer.echo(f'{len(rows)} entrée(s)')


@watch_app.command('remove')
def watch_remove(pattern: str = typer.Argument(..., help='Pattern (ou sa forme normalisée)')) -> None:
    """Retire une entrée de la whitelist (par forme normalisée)."""
    store = Store(load_settings().db_path)
    try:
        if not store.watchlist_remove(normalize(pattern)):
            typer.echo(f'{pattern!r} (norm {normalize(pattern)!r}) introuvable dans la whitelist', err=True)
            raise typer.Exit(code=1)
        typer.echo(f'🗑️  retiré : {pattern!r}')
    finally:
        store.close()


@watch_app.command('test')
def watch_test(text: str = typer.Argument(..., help='Texte à tester contre la whitelist')) -> None:
    """Teste un texte contre la whitelist (mêmes règles que le pipeline)."""
    store = Store(load_settings().db_path)
    try:
        rows = store.watchlist_all()
    finally:
        store.close()
    rules, _warnings = compile_rules(rows)
    hits = match_text(text, rules)
    if hits:
        typer.echo('🎯 match : ' + ', '.join(hits))
    else:
        typer.echo('aucun match')


@app.command()
def canary() -> None:
    """Envoie un message de test (canary) sur le webhook Discord pour valider la config."""
    _configure_logging()
    settings = load_settings()
    if not settings.discord_enabled or not settings.discord_webhook_url:
        typer.echo('DISCORD_WEBHOOK_URL non configuré (env ou .env)', err=True)
        raise typer.Exit(code=2)

    async def _send() -> bool:
        async with httpx.AsyncClient() as client:
            return bool(await notify_canary(settings.discord_webhook_url, client=client))

    ok = asyncio.run(_send())
    if not ok:
        typer.echo('❌ canary NON délivré (webhook invalide ou injoignable) — vérifiez DISCORD_WEBHOOK_URL', err=True)
        raise typer.Exit(code=1)
    typer.echo('canary envoyé sur le webhook Discord ✅')


@app.command()
def bot(
    unregister: bool = typer.Option(False, '--unregister', help='Supprime les commandes de la guilde puis sort'),
) -> None:
    """Lance le bot Discord seul (debug / enregistrement des commandes slash)."""
    _configure_logging()
    settings = load_settings()
    if not settings.bot_enabled:
        typer.echo('DISCORD_BOT_TOKEN et DISCORD_GUILD_ID (numérique) requis', err=True)
        raise typer.Exit(code=2)
    from .bot import run_bot

    asyncio.run(run_bot(settings, unregister=unregister))
    typer.echo('commandes de la guilde supprimées ✅' if unregister else 'bot arrêté')


def main() -> None:
    app()


if __name__ == '__main__':
    main()
