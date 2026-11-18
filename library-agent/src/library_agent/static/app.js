'use strict';
// Client du chat library-agent. Aucune dépendance.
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
  const res = await fetch(path, {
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
  item.scrollIntoView({block: 'end'});
}

function setBusy(busy) {
  $('send').disabled = busy;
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

async function enterChat(name) {
  $('who').textContent = name;
  $('log').replaceChildren();
  show('chat');
  const {status, data} = await api('GET', '/api/history');
  if (status === 200) (data.messages || []).forEach((m) => addMessage(m.role, m.text));
}

function expire() {
  show('login');
  setAlert('login-error', 'Ta session a expiré. Reconnecte-toi.');
}

async function send(text) {
  text = text.trim();
  if (!text || $('send').disabled) return;
  setAlert('chat-error', '');
  addMessage('user', text);
  $('msg').value = '';
  setBusy(true);
  try {
    const {status, data} = await api('POST', '/api/chat', {text});
    if (status === 200) addMessage('agent', data.reply);
    else if (status === 401) expire();
    else setAlert('chat-error', data.error || GENERIC_ERROR);
  } catch {
    setAlert('chat-error', 'Connexion perdue. Ta question est peut-être encore en cours : recharge la page dans une minute.');
  } finally {
    setBusy(false);
  }
}

$('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  setAlert('login-error', '');
  $('login-submit').disabled = true;
  try {
    const {status, data} = await api('POST', '/api/login', {
      username: $('username').value.trim(),
      password: $('password').value,
    });
    $('password').value = '';
    if (status === 200) {
      await enterChat(data.name);
    } else {
      setAlert('login-error', data.error || GENERIC_ERROR);
      $('password').focus();
    }
  } catch {
    setAlert('login-error', 'Connexion impossible pour le moment. Réessaie dans un instant.');
  } finally {
    $('login-submit').disabled = false;
  }
});

$('toggle-pw').addEventListener('click', () => {
  const reveal = $('password').type === 'password';
  $('password').type = reveal ? 'text' : 'password';
  $('toggle-pw').textContent = reveal ? 'Masquer' : 'Afficher';
  $('toggle-pw').setAttribute('aria-pressed', String(reveal));
});

$('logout').addEventListener('click', async () => {
  try { await api('POST', '/api/logout', {}); } catch { /* la session expirera côté serveur */ }
  setAlert('login-error', '');
  show('login');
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
// « {titre} » est remplacé par le champ #title quand la page en a un (variante guidée).
document.querySelectorAll('[data-prompt]').forEach((button) => {
  button.addEventListener('click', () => {
    let text = button.dataset.prompt;
    if (text.includes('{titre}')) {
      const title = $('title');
      const value = title.value.trim();
      title.setAttribute('aria-invalid', String(!value));
      if (!value) { title.focus(); return; }
      text = text.replace('{titre}', value);
    }
    if ('send' in button.dataset) {
      send(text);
    } else {
      $('msg').value = text;
      $('msg').focus();
    }
  });
});

(async () => {
  try {
    const {status, data} = await api('GET', '/api/me');
    if (status === 200) await enterChat(data.name);
    else show('login');
  } catch {
    show('login');
  }
})();
