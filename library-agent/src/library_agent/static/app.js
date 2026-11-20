'use strict';
// Client du chat library-agent. Aucune dépendance.
// La page est servie à la même adresse que Jellyfin web : elle lit la session Jellyfin du navigateur
// et l'échange contre une session de l'assistant. Personne ne saisit de mot de passe ici.
// Tout texte reçu (réponses de l'agent, erreurs) passe par textContent, jamais innerHTML.
const $ = (id) => document.getElementById(id);
const WAIT_HINTS = [
  [0, 'Je regarde…'],
  [8, 'Je vérifie les téléchargements et les sources…'],
  [30, 'C’est plus long que d’habitude, je continue…'],
];
const GENERIC_ERROR = 'Ça n’a pas marché. Réessaie dans un instant.';
let waitTimer = null;
let stepTimer = null;
let liveStep = null; // ce que l'agent fait en ce moment, d'après le serveur (api/status)

async function api(method, path, body) {
  const res = await fetch(path, { // chemins relatifs : la page vit sous un préfixe (/assistant/)
    method,
    credentials: 'same-origin',
    headers: body ? {'Content-Type': 'application/json'} : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  let data = {};
  try { data = await res.json(); } catch { /* corps vide */ }
  return {status: res.status, data};
}

function show(view) {
  $('login').hidden = view !== 'login';
  $('chat').hidden = view !== 'chat';
  $('report').hidden = view !== 'report';
  $('admin').hidden = view !== 'admin';
}

function fill(id, lines, empty) {
  $(id).replaceChildren(...(lines.length ? lines : [empty]).map((text) => {
    const item = document.createElement('li');
    item.textContent = text;
    return item;
  }));
}

const when = (seconds) => new Date(seconds * 1000).toLocaleString('fr-FR', {day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit'});

function setAlert(id, text) {
  $(id).textContent = text || '';
  $(id).hidden = !text;
}

function addMessage(role, text) {
  const item = document.createElement('article');
  item.className = `msg msg-${role}`;
  const who = document.createElement('p');
  who.className = 'msg-who';
  who.textContent = role === 'user' ? 'Toi' : 'L’assistant';
  const body = document.createElement('p');
  body.className = 'msg-text';
  body.textContent = text;
  item.append(who, body);
  $('log').append(item);
  syncReset();
  item.scrollIntoView({block: 'end'});
}

// « Effacer la conversation » : visible dès qu'il y a un message ; le premier appui demande, le second efface.
let resetArmed = null;

function syncReset() {
  clearTimeout(resetArmed);
  resetArmed = null;
  $('reset').textContent = 'Effacer la conversation';
  $('reset').hidden = !$('log').children.length;
}

function setBusy(busy) {
  $('send').disabled = busy;
  $('reset').disabled = busy; // pas d'effacement pendant qu'une réponse arrive
  clearInterval(waitTimer);
  clearInterval(stepTimer);
  liveStep = null;
  $('status').hidden = !busy;
  if (!busy) return;
  const started = Date.now();
  stepTimer = setInterval(async () => {
    try {
      const {status, data} = await api('GET', 'api/status');
      liveStep = status === 200 ? data.step : null;
    } catch { /* hors ligne : on garde le message d'attente ordinaire */ }
  }, 2000);
  const tick = () => {
    const elapsed = (Date.now() - started) / 1000;
    const hint = liveStep || WAIT_HINTS.filter(([after]) => elapsed >= after).pop()[1];
    if ($('status').textContent !== hint) $('status').textContent = hint; // pas de ré-annonce inutile au lecteur d'écran
  };
  tick();
  waitTimer = setInterval(tick, 1000);
  $('status').scrollIntoView({block: 'end'});
}

// Jeton de la session Jellyfin web de ce navigateur ; null = pas connecté à Jellyfin ici.
function jellyfinToken() {
  try {
    const servers = JSON.parse(localStorage.getItem('jellyfin_credentials') || '{}').Servers || [];
    const server = servers.find((s) => s && typeof s.AccessToken === 'string' && s.AccessToken);
    return server ? server.AccessToken : null;
  } catch {
    return null; // stockage bloqué ou contenu illisible
  }
}

// Ouvre (ou rouvre) la session de l'assistant avec le compte Jellyfin du navigateur.
// Rend {name} en cas de succès, {error} sinon (error vide = simplement pas connecté à Jellyfin).
async function connect() {
  const token = jellyfinToken();
  try {
    if (!token) {
      await api('POST', 'api/logout', {}); // déconnecté de Jellyfin = déconnecté de l'assistant
      return {error: ''};
    }
    const {status, data} = await api('POST', 'api/sso', {token});
    if (status === 200) return {name: data.name, admin: data.admin === true};
    return {error: status === 401 ? '' : (data.error || GENERIC_ERROR)};
  } catch {
    return {error: 'Connexion impossible pour le moment. Réessaie dans un instant.'};
  }
}

// Réponse perdue en route (réseau coupé, téléphone verrouillé, passage à une autre appli) : l'agent a continué
// et l'a rangée dans l'historique. On l'y cherche pendant deux minutes et demie.
async function recover(text) {
  for (let attempt = 0; attempt < 40; attempt += 1) {
    try {
      const {status, data} = await api('GET', 'api/history');
      if (status === 401) return null;
      const messages = (status === 200 && data.messages) || [];
      const [question, reply] = messages.slice(-2);
      if (reply && question.role === 'user' && question.text === text && reply.role === 'agent') return reply.text;
    } catch { /* toujours hors ligne */ }
    await new Promise((resolve) => setTimeout(resolve, 4000));
  }
  return null;
}

function showLogin(error) {
  setAlert('login-error', error);
  show('login');
}

// Signalement : le bouton « Signaler » d'une fiche de LA TV (jellyfin.js) ouvre cette page avec #signaler=<identifiant>.
// On lit la fiche dans Jellyfin, on demande le souci, et le tout part comme un message ordinaire de la conversation.
const REPORT_PREFIX = 'Signalement : '; // reconnu par le serveur (audit) et par soul.md
let reportSubject = '';

function languageName(code) {
  if (!code || code === 'und') return 'langue non précisée';
  try {
    return new Intl.DisplayNames(['fr'], {type: 'language'}).of(code) || code;
  } catch {
    return code; // code inconnu du navigateur
  }
}

function tracks(item, type) {
  const found = (item.MediaStreams || []).filter((s) => s.Type === type).map((s) => languageName(s.Language));
  return [...new Set(found)].join(', ') || 'aucun';
}

// « film « Dune » (2021) », « série « From », saison 1, épisode 3 » ; null si ce n'est ni un film ni une série.
function describe(item) {
  const year = item.ProductionYear ? ` (${item.ProductionYear})` : '';
  const season = (n) => (Number.isInteger(n) ? `, saison ${n}` : '');
  if (item.Type === 'Movie' && item.Name) return `film « ${item.Name} »${year}`;
  if (item.Type === 'Series' && item.Name) return `série « ${item.Name} »${year}`;
  if (item.Type === 'Season' && item.SeriesName) return `série « ${item.SeriesName} »${season(item.IndexNumber)}`;
  if (item.Type === 'Episode' && item.SeriesName && Number.isInteger(item.IndexNumber)) {
    return `série « ${item.SeriesName} »${season(item.ParentIndexNumber)}, épisode ${item.IndexNumber}`;
  }
  return null;
}

async function openReport(id, at) { // `at` : moment de la lecture (« 34:12 ») quand on vient du lecteur
  $('back').href = `/web/#/details?id=${id}`; // « Retour à LA TV » ramène à la fiche d'où l'on vient
  try {
    const res = await fetch(`/Items/${id}`, {headers: {Authorization: `MediaBrowser Token="${jellyfinToken()}"`}});
    const item = res.ok ? await res.json() : {};
    const label = describe(item);
    if (!label) throw new Error('fiche illisible');
    const hasFile = (item.MediaStreams || []).length > 0; // une série ou une saison n'a pas de fichier à elle
    reportSubject = `${label}.${hasFile ? ` Dans le fichier, audio : ${tracks(item, 'Audio')} ; sous-titres : ${tracks(item, 'Subtitle')}.` : ''}`
      + (at ? ` Souci remarqué à ${at} de la lecture.` : '');
    $('report-title').textContent = at ? `${label}, à ${at}` : label;
    $('report-form').reset();
    setAlert('report-error', '');
    show('report');
  } catch {
    closeReport();
    setAlert('chat-error', 'Je n’ai pas retrouvé ce titre. Décris-moi ton souci ici, en donnant son nom.');
  }
}

function closeReport() {
  history.replaceState(null, '', location.pathname); // recharger la page ne rouvre pas le signalement
  show('chat');
}

// « Tes demandes » : où en est ce que tu as demandé ou fait remplacer. Lu à l'ouverture et après chaque réponse.
async function loadFollowups() {
  try {
    const {status, data} = await api('GET', 'api/followups');
    const items = (status === 200 && data.items) || [];
    fill('followup-list', items.map((item) => `${item.state === 'done' ? '✓ ' : ''}${item.label} : ${item.detail}`), '');
    $('followups').hidden = !items.length;
  } catch { /* un confort : la conversation marche sans */ }
}

const ACTIONS = {
  signalement: 'Signalement', remplacement: 'Remplacement', changement_profil: 'Changement de qualité',
  telecharger_resultat: 'Version choisie', demande_media: 'Demande', relancer_recherche: 'Recherche relancée',
  sous_titres: 'Sous-titres ajoutés', recalage_sous_titres: 'Sous-titres recalés', denied: 'Accès refusé',
};

// Vue réservée à l'administrateur : le serveur revérifie le droit auprès de LA TV à chaque ouverture.
async function openAdmin() {
  show('admin');
  setAlert('admin-error', '');
  try {
    const {status, data} = await api('POST', 'api/admin', {token: jellyfinToken() || '-'});
    if (status !== 200) { setAlert('admin-error', data.error || GENERIC_ERROR); return; }
    fill('admin-people', data.people.map((p) => `${p.name} : ${p.messages} message(s), ${p.reports} signalement(s), ${p.actions} action(s). Vu le ${when(p.last)}`), 'Personne pour l’instant.');
    fill('admin-events', data.events.map((e) => `${when(e.ts)} · ${e.name} · ${ACTIONS[e.action] || e.action} : ${e.detail.replace(/^Signalement : /, '')}`), 'Rien pour l’instant.');
    fill('admin-pending', data.pending.map((p) => `${p.name} attend ${p.label} depuis le ${when(p.since)}`), 'Rien en attente.');
    fill('admin-tokens', data.tokens.map((t) => `${t.day} : ${Number(t.tokens).toLocaleString('fr-FR')} tokens`), 'Aucune mesure.');
  } catch {
    setAlert('admin-error', 'Connexion impossible pour le moment. Réessaie dans un instant.');
  }
}

// Demande venue de la recherche de LA TV (jellyfin.js) : #demander=<titre cherché>. On remplit la saisie sans envoyer :
// un lien fabriqué ailleurs ne doit rien pouvoir faire faire à l'assistant sans un appui sur « Envoyer ».
function openAsk(raw) {
  let title = '';
  try { title = decodeURIComponent(raw); } catch { /* adresse abîmée */ }
  title = title.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, 80);
  history.replaceState(null, '', location.pathname);
  if (!title) return;
  $('msg').value = `Peux-tu ajouter ce titre : ${title}`;
  $('msg').focus();
}

async function start() {
  const session = await connect();
  if (!session.name) { showLogin(session.error); return; }
  $('who').textContent = session.name;
  $('admin-open').hidden = !session.admin;
  $('log').replaceChildren();
  syncReset();
  show('chat');
  try {
    const {status, data} = await api('GET', 'api/history');
    if (status === 200) (data.messages || []).forEach((m) => addMessage(m.role, m.text));
  } catch { /* l'historique est un confort : la conversation reste utilisable sans lui */ }
  loadFollowups();
  const reported = /^#signaler=([0-9a-f]{32})(?:&t=(\d{1,2}(?::\d{2}){1,2}))?$/i.exec(location.hash);
  const asked = /^#demander=(.+)$/.exec(location.hash);
  if (reported) openReport(reported[1], reported[2]);
  else if (asked) openAsk(asked[1]);
}

async function send(text) {
  text = text.trim();
  if (!text || $('send').disabled) return;
  setAlert('chat-error', '');
  addMessage('user', text);
  $('msg').value = '';
  setBusy(true);
  try {
    let {status, data} = await api('POST', 'api/chat', {text});
    if (status === 401) { // session de l'assistant expirée : on la rouvre sans rien demander
      const session = await connect();
      if (!session.name) { showLogin(session.error); return; }
      if (session.name !== $('who').textContent) { location.reload(); return; } // autre compte Jellyfin entre-temps
      ({status, data} = await api('POST', 'api/chat', {text}));
    }
    if (status === 200) addMessage('agent', data.reply);
    else if (status >= 502) throw new Error('relais'); // le relais a coupé avant la fin : la réponse arrivera dans l'historique
    else setAlert('chat-error', data.error || GENERIC_ERROR);
  } catch {
    const reply = await recover(text);
    if (reply) addMessage('agent', reply);
    else setAlert('chat-error', 'Connexion perdue, et je n’ai pas retrouvé la réponse. Repose ta question.');
  } finally {
    setBusy(false);
    loadFollowups(); // la réponse a pu lancer une demande ou un remplacement
  }
}

$('reset').addEventListener('click', async () => {
  if (!resetArmed) {
    $('reset').textContent = 'Effacer pour de bon ?';
    resetArmed = setTimeout(syncReset, 4000); // sans second appui, on n'efface rien
    return;
  }
  syncReset();
  try {
    const {status} = await api('POST', 'api/reset', {});
    if (status === 200) {
      $('log').replaceChildren();
      setAlert('chat-error', '');
      syncReset();
    } else if (status === 401) {
      start();
    } else {
      setAlert('chat-error', GENERIC_ERROR);
    }
  } catch {
    setAlert('chat-error', 'Connexion impossible pour le moment. Réessaie dans un instant.');
  }
});

$('report-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const reason = new FormData(e.target).get('reason');
  if (!reason) { setAlert('report-error', 'Choisis d’abord le souci.'); return; }
  const comment = $('report-comment').value.trim();
  closeReport();
  send(`${REPORT_PREFIX}${reportSubject} Souci : ${reason}.${comment ? ` Précision : ${comment}` : ''}`);
});

$('report-form').addEventListener('change', () => setAlert('report-error', ''));
$('report-cancel').addEventListener('click', closeReport);
$('admin-open').addEventListener('click', openAdmin);
$('admin-close').addEventListener('click', () => show('chat'));

$('composer').addEventListener('submit', (e) => {
  e.preventDefault();
  send($('msg').value);
});

$('msg').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
    e.preventDefault();
    send($('msg').value);
  }
});

// Boutons de question toute faite : data-prompt remplit la saisie, data-send envoie directement.
document.querySelectorAll('[data-prompt]').forEach((button) => {
  button.addEventListener('click', () => {
    if ('send' in button.dataset) {
      send(button.dataset.prompt);
    } else {
      $('msg').value = button.dataset.prompt;
      $('msg').focus();
    }
  });
});

// Dans l'application Android de Jellyfin, la touche « retour » appelle cette fonction (celle de Jellyfin web
// n'existe pas sur cette page).
window.NavigationHelper = {
  goBack() { location.assign($('back').getAttribute('href')); },
};

start();
