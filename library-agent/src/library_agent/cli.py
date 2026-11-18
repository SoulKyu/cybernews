import logging

import typer

from .config import load_settings
from .store import Store

app = typer.Typer(help='library-agent : assistant web pour le debug/acquisition Sonarr/Radarr/Prowlarr/Jellyseerr')


def _configure_logging() -> None:
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    for name in ('httpx', 'httpx2'):  # une ligne INFO par appel sortant, sans intérêt en production
        logging.getLogger(name).setLevel(logging.WARNING)


@app.command()
def serve() -> None:
    """Mode pod K8s : page de chat + API + métriques + traitement LLM."""
    _configure_logging()
    from .server import serve as serve_loop

    serve_loop(load_settings())


@app.command()
def revoke(user: str = typer.Option(..., '--user', help='identifiant Jellyfin')) -> None:
    """Ferme toutes les sessions d'un utilisateur (ex. compte désactivé dans Jellyfin)."""
    store = Store(load_settings().db_path)
    try:
        closed = store.delete_user_sessions(user)
    finally:
        store.close()
    typer.echo(f'{closed} session(s) fermée(s) pour {user}')


def main() -> None:
    app()


if __name__ == '__main__':  # le conteneur lance « python -m library_agent.cli »
    main()
