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
}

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
  $('status').hidden = !busy;
  if (!busy) return;
  const started = Date.now();
  const tick = () => {
    const elapsed = (Date.now() - started) / 1000;
    const hint = WAIT_HINTS.filter(([after]) => elapsed >= after).pop()[1];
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
    if (status === 200) return {name: data.name};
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

async function start() {
  const session = await connect();
  if (!session.name) { showLogin(session.error); return; }
  $('who').textContent = session.name;
  $('log').replaceChildren();
  syncReset();
  show('chat');
  try {
    const {status, data} = await api('GET', 'api/history');
    if (status === 200) (data.messages || []).forEach((m) => addMessage(m.role, m.text));
  } catch { /* l'historique est un confort : la conversation reste utilisable sans lui */ }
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
  goBack() { location.assign('/web/'); },
};

start();
