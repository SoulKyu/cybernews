import re
from pathlib import Path

import library_agent

STATIC_DIR = Path(library_agent.__file__).parent / 'static'
SERVED = {f'/static/{p.name}' for p in STATIC_DIR.iterdir()}


def test_static_files_present():
    assert SERVED == {f'/static/{name}' for name in [
        'index.html', 'app.css', 'app.js', 'fonts.css', 'open-props.min.css', 'jellyfin.js',
        'inter-latin-wght-normal.woff2']}


def test_index_is_csp_clean():
    """La CSP interdit tout ce qui est en ligne ou externe : la page ne doit rien contenir de tel."""
    html = (STATIC_DIR / 'index.html').read_text()
    assert 'http://' not in html and 'https://' not in html  # aucun CDN
    assert '<style' not in html and ' style=' not in html
    assert re.findall(r'<script(?![^>]*\bsrc=)', html) == []  # aucun script en ligne
    assert re.search(r'\son[a-z]+=', html) is None  # aucun onclick= et consorts
    assert 'demo' not in html
    refs = re.findall(r'(?:href|src)="([^"]+)"', html)
    assert '/web/' in refs  # retour à Jellyfin web, servi à la même adresse
    for ref in refs:
        # liens relatifs : la page est servie sous un préfixe (/assistant/), un chemin absolu en sortirait
        assert ref == '/web/' or (not ref.startswith('/') and f'/{ref}' in SERVED), ref
    assert 'type="password"' not in html and '<form id="login-form"' not in html  # plus aucun mot de passe saisi ici


def test_own_css_and_js_reference_nothing_external():
    for name in ['app.css', 'fonts.css', 'app.js', 'jellyfin.js']:
        text = (STATIC_DIR / name).read_text()
        assert 'http://' not in text and 'https://' not in text, name
    for ref in re.findall(r'url\(([^)]+)\)', (STATIC_DIR / 'fonts.css').read_text()):
        assert f'/static/{ref}' in SERVED, ref  # relatif à fonts.css, lui-même dans static/
    js = (STATIC_DIR / 'app.js').read_text()
    assert re.findall(r"""['"]/(?:api|static)/""", js) == []  # appels relatifs, jamais /api/...


def test_js_never_injects_html():
    js = (STATIC_DIR / 'app.js').read_text()
    code = '\n'.join(line.split('//')[0] for line in js.splitlines())  # hors commentaires
    assert 'innerHTML' not in code and 'insertAdjacentHTML' not in code and 'eval(' not in code


def test_jellyfin_script_opens_the_assistant_in_place():
    """jellyfin.js est chargé par Jellyfin web, pas par notre page : il empêche l'ouverture dans un navigateur externe."""
    js = (STATIC_DIR / 'jellyfin.js').read_text()
    assert 'jellyfin.js' not in (STATIC_DIR / 'index.html').read_text()
    assert "addEventListener('click'" in js and '\n}, true);\n' in js  # phase de capture : avant Jellyfin web
    assert 'stopImmediatePropagation' in js and 'location.assign' in js
    assert 'link.origin !== location.origin' in js  # jamais vers une autre adresse que celle de Jellyfin
    assert 'innerHTML' not in js and 'localStorage' not in js and 'fetch(' not in js  # il ne touche à rien d'autre


def test_android_back_button_returns_to_jellyfin():
    # l'application Android appelle window.NavigationHelper.goBack() à l'appui sur « retour »
    js = (STATIC_DIR / 'app.js').read_text()
    assert re.search(r"window\.NavigationHelper = \{\s*goBack", js)


def test_page_has_a_two_tap_reset_button():
    html = (STATIC_DIR / 'index.html').read_text()
    js = (STATIC_DIR / 'app.js').read_text()
    assert re.search(r'<button type="button" id="reset"[^>]*hidden>Effacer la conversation</button>', html)
    assert "'api/reset'" in js and 'Effacer pour de bon ?' in js  # premier appui : on demande, second : on efface
    assert 'confirm(' not in js  # pas de boîte de dialogue native : l'application Android ne les affiche pas toutes


# Charte graphique de LA TV : les couleurs du thème ElegantFin v26.09.05 que Jellyfin charge (DESIGN.md §9).
ELEGANTFIN = {'#111827', '#1d2635', 'rgba(30, 40, 54, .8)', 'rgba(30, 40, 54, .9)', '#384252', '#47505c', '#9ca3af',
              '#d1d5db', '#fff', '#3d36b2', '#756fe2', '#2563eb', '#d95454'}


def test_every_colour_comes_from_the_jellyfin_theme():
    css = (STATIC_DIR / 'app.css').read_text()
    used = set(re.findall(r'#[0-9a-fA-F]{3,8}\b|rgba?\([^)]*\)|hsla?\([^)]*\)', css))
    assert used and used <= ELEGANTFIN, used - ELEGANTFIN
    assert "font-family: 'Inter'" in (STATIC_DIR / 'fonts.css').read_text() and "'Inter', sans-serif" in css
    assert 'content="#1d2635"' in (STATIC_DIR / 'index.html').read_text()  # barre du navigateur : haut du dégradé


def test_jellyfin_script_adds_a_report_button_that_opens_the_assistant_on_that_title():
    js = (STATIC_DIR / 'jellyfin.js').read_text()
    assert "'.itemDetailPage:not(.hide) .mainDetailButtons'" in js and "'Signaler'" in js
    assert 'location.assign(`/assistant/#signaler=${id[1]}`)' in js
    # Jellyfin web remplace document.createElement par celui de son polyfill, qui plante sur l'option {is: ...}
    assert "document.createElement('button');" in js and '{is:' not in js
    assert '[0-9a-f]{32}' in js  # l'identifiant Jellyfin est validé avant d'entrer dans l'adresse


def test_page_has_a_report_screen_sent_as_an_ordinary_message():
    from library_agent.server import REPORT_PREFIX

    html = (STATIC_DIR / 'index.html').read_text()
    js = (STATIC_DIR / 'app.js').read_text()
    assert '<section id="report" hidden>' in html and len(re.findall(r'<input type="radio" name="reason"', html)) == 6
    assert '<form id="report-form" novalidate>' in html  # pas de bulle de validation native : notre message à la place
    assert f"const REPORT_PREFIX = '{REPORT_PREFIX}';" in js and 'send(`${REPORT_PREFIX}' in js
    assert "/^#signaler=([0-9a-f]{32})(?:&t=(\\d{1,2}(?::\\d{2}){1,2}))?$/i" in js  # identifiant et moment validés avant usage
    assert 'fetch(`/Items/${id}`' in js and "Token=\"${jellyfinToken()}\"" in js


def test_page_has_followups_live_step_and_admin_view():
    html = (STATIC_DIR / 'index.html').read_text()
    js = (STATIC_DIR / 'app.js').read_text()
    assert '<section id="followups" hidden>' in html and "'api/followups'" in js
    assert "'api/status'" in js and 'liveStep ||' in js  # la phrase de l'outil en cours remplace le message d'attente
    assert '<section id="admin" hidden>' in html and '<button type="button" id="admin-open" class="quiet" hidden>' in html
    assert "api('POST', 'api/admin', {token: jellyfinToken()" in js  # le droit est revérifié par le serveur à chaque ouverture


def test_jellyfin_script_reports_from_the_player_and_asks_from_an_empty_search():
    js = (STATIC_DIR / 'jellyfin.js').read_text()
    assert "'.videoOsdBottom .btnSubtitles'" in js and "getAttribute('data-id')" in js  # l'identifiant posé par Jellyfin web
    assert '`/assistant/#signaler=${id[0]}${at ? `&t=${at[0]}` : \'\'}`' in js
    assert "document.querySelector('.noItemsMessage')" in js and 'encodeURIComponent(query.slice(0, 80))' in js
    assert js.count('document.createElement(') == js.count("document.createElement('")  # jamais l'option {is}, ni de nom calculé


def test_a_title_asked_from_the_search_is_prefilled_but_never_sent_by_the_page():
    js = (STATIC_DIR / 'app.js').read_text()
    body = js[js.index('function openAsk('):js.index('async function start()')]
    assert "$('msg').value = `Peux-tu ajouter ce titre : ${title}`" in body and 'slice(0, 80)' in body
    assert 'send(' not in body  # un lien fabriqué ailleurs ne fait rien faire à l'assistant
    assert 'Souci remarqué à ${at} de la lecture.' in js
