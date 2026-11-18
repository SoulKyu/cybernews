import re
from pathlib import Path

import library_agent

STATIC_DIR = Path(library_agent.__file__).parent / 'static'
SERVED = {f'/static/{p.name}' for p in STATIC_DIR.iterdir()}


def test_static_files_present():
    assert SERVED == {f'/static/{name}' for name in [
        'index.html', 'app.css', 'app.js', 'fonts.css', 'open-props.min.css',
        'atkinson-hyperlegible-next-latin-wght-normal.woff2', 'bricolage-grotesque-latin-wght-normal.woff2']}


def test_index_is_csp_clean():
    """La CSP interdit tout ce qui est en ligne ou externe : la page ne doit rien contenir de tel."""
    html = (STATIC_DIR / 'index.html').read_text()
    assert 'http://' not in html and 'https://' not in html  # aucun CDN
    assert '<style' not in html and ' style=' not in html
    assert re.findall(r'<script(?![^>]*\bsrc=)', html) == []  # aucun script en ligne
    assert re.search(r'\son[a-z]+=', html) is None  # aucun onclick= et consorts
    assert 'demo' not in html
    for ref in re.findall(r'(?:href|src)="([^"]+)"', html):
        assert ref in SERVED, ref


def test_own_css_and_js_reference_nothing_external():
    for name in ['app.css', 'fonts.css', 'app.js']:
        text = (STATIC_DIR / name).read_text()
        assert 'http://' not in text and 'https://' not in text, name
    for ref in re.findall(r'url\(([^)]+)\)', (STATIC_DIR / 'fonts.css').read_text()):
        assert ref in SERVED, ref


def test_js_never_injects_html():
    js = (STATIC_DIR / 'app.js').read_text()
    code = '\n'.join(line.split('//')[0] for line in js.splitlines())  # hors commentaires
    assert 'innerHTML' not in code and 'insertAdjacentHTML' not in code and 'eval(' not in code
