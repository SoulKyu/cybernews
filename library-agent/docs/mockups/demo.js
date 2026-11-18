'use strict';
// MAQUETTE UNIQUEMENT — simule /api/* pour ouvrir la page sans serveur. Ce fichier n'est pas livré en production.
// ?etat=chat ouvre directement la conversation ; le mot de passe « faux » montre l'erreur de connexion ;
// un message contenant « lent » simule une réponse longue (12 s) pour voir les messages d'attente.
(() => {
  const ANSWER = 'Dark, saison 1, épisode 2 : l’épisode est bien suivi, mais aucun fichier n’a encore été trouvé.\n\n'
    + '• Dernière recherche il y a 2 heures : aucun résultat en français.\n'
    + '• 2 sources sur 5 sont en panne en ce moment.\n\n'
    + 'Je peux relancer une recherche maintenant si tu veux.';
  const preset = new URLSearchParams(location.search).get('etat') === 'chat';
  let user = preset ? 'Marie' : null;
  const history = preset ? [
    {role: 'user', text: 'Pourquoi le dernier épisode de Dark n’est pas là ?'},
    {role: 'agent', text: ANSWER},
  ] : [];
  const json = (status, data) => new Response(JSON.stringify(data), {status, headers: {'Content-Type': 'application/json'}});
  const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  window.fetch = async (path, opts = {}) => {
    const body = opts.body ? JSON.parse(opts.body) : {};
    if (path === '/api/me') return user ? json(200, {name: user}) : json(401, {});
    if (path === '/api/history') return json(200, {messages: history});
    if (path === '/api/logout') { user = null; history.length = 0; return json(200, {}); }
    if (path === '/api/login') {
      await wait(600);
      if (body.password === 'faux') return json(401, {error: 'Identifiant ou mot de passe incorrect.'});
      user = body.username || 'Marie';
      return json(200, {name: user});
    }
    if (path === '/api/chat') {
      await wait(body.text.toLowerCase().includes('lent') ? 12000 : 2500);
      history.push({role: 'user', text: body.text}, {role: 'agent', text: ANSWER});
      return json(200, {reply: ANSWER});
    }
    return json(404, {});
  };
  document.getElementById('demo-note').hidden = false;
})();
