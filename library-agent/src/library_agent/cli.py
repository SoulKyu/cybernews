import asyncio
import logging

import httpx
import typer

from .config import load_settings
from .messenger import SendError, send_message

app = typer.Typer(help='library-agent : agent Messenger pour le debug/acquisition Sonarr/Radarr/Prowlarr/Jellyseerr')


def _configure_logging() -> None:
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    logging.getLogger('httpx').setLevel(logging.WARNING)  # les URLs graph contiennent le token


@app.command()
def serve() -> None:
    """Mode pod K8s : webhook Messenger + métriques + traitement LLM."""
    _configure_logging()
    from .server import serve as serve_loop

    settings = load_settings()
    if not settings.messenger_enabled:
        raise typer.BadParameter('MESSENGER_PAGE_ACCESS_TOKEN / MESSENGER_APP_SECRET / MESSENGER_VERIFY_TOKEN requis')
    serve_loop(settings)


@app.command()
def canary(
    to: str = typer.Option(..., '--to', help='PSID ou id de fil de groupe destinataire'),
    text: str = typer.Option('library-agent en ligne ✅', '--text', help='message de test'),
) -> None:
    """Envoie un message de test via la Send API (valide le page access token)."""
    _configure_logging()
    settings = load_settings()
    if not settings.messenger_page_access_token:
        raise typer.BadParameter('MESSENGER_PAGE_ACCESS_TOKEN requis')
    try:
        async def _send() -> None:
            async with httpx.AsyncClient() as client:
                await send_message(client, settings.messenger_graph_base_url,
                                   settings.messenger_page_access_token, to, text)

        asyncio.run(_send())
    except (SendError, httpx.HTTPError) as e:
        # jamais str(e) ici : une HTTPStatusError contiendrait l'URL avec le page access token
        typer.echo(f'envoi échoué: {type(e).__name__} {e if isinstance(e, SendError) else ""}', err=True)
        raise typer.Exit(code=1)
    typer.echo(f'message envoyé à {to}')


def main() -> None:
    app()
