"""Helpers partagés entre les tests (importés via `from conftest import ...`)."""

from datetime import UTC, datetime
from pathlib import Path

from pydantic_ai.models.test import TestModel

from cybernews_agent.config import Settings

FIXTURE = (Path(__file__).parent / 'fixtures' / 'feed.xml').read_bytes()
GOOD_URL = 'https://example.com/rss'
DOWN_URL = 'https://example.com/down'


def report_args() -> dict:
    return {
        'feed_name': 'x',
        'generated_at': datetime(2026, 11, 5, 12, tzinfo=UTC).isoformat(),
        'period': '2026-11-05',
        'items': [{'title': 'a', 'link': 'https://example.com/a', 'published': '', 'summary': ''}],
        'vulnerabilities': [],
        'attacker_perspective': {'attack_chain': [], 'mitre_attack_ttps': [], 'prerequisites': [], 'iocs': []},
        'mitigations': [],
        'detection': [],
        'sources': [],
    }


def verdict_args(approved: bool = True) -> dict:
    return {
        'reviewer_model': 'm',
        'approved': approved,
        'issues': [],
        'suggestions': [],
        'reviewed_at': datetime(2026, 11, 5, 13, tzinfo=UTC).isoformat(),
    }


def write_feeds(tmp_path: Path, urls: dict[str, str]) -> Path:
    p = tmp_path / 'feeds.yaml'
    lines = ['feeds:']
    for name, url in urls.items():
        lines += [f'  - name: {name}', f'    url: {url}']
    p.write_text('\n'.join(lines) + '\n')
    return p


def make_settings(tmp_path: Path, feeds_path: Path) -> Settings:
    return Settings(
        mistral_api_key='k',
        feeds_config=feeds_path,
        data_dir=tmp_path / 'data',
        reports_dir=tmp_path / 'reports',
        enrichment_enabled=False,  # pas d'appel KEV/EPSS en test
    )


def fake_models() -> dict:
    return {
        'analyst': TestModel(custom_output_args=report_args()),
        'zai-glm-5-3': TestModel(custom_output_args=verdict_args(True)),
        'deepseek-v4-1-flash-1017': TestModel(custom_output_args=verdict_args(True)),
    }
