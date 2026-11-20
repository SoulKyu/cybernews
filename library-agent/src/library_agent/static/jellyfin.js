'use strict';
// Chargé par Jellyfin web (balise ajoutée à son index.html au démarrage du pod Jellyfin), pas par l'assistant.
// Le lien « Assistant » du menu porte target="_blank" : dans les applications mobiles, Jellyfin web confie alors
// l'adresse au navigateur du téléphone, qui n'a pas la session de l'application. On l'ouvre sur place.
document.addEventListener('click', (event) => {
  const link = event.target instanceof Element ? event.target.closest('a[href$="/assistant/"]') : null;
  if (!link || link.origin !== location.origin) return; // application branchée sur une autre adresse : on ne change rien
  event.preventDefault();
  event.stopImmediatePropagation(); // avant l'écouteur de Jellyfin web, qui appellerait le navigateur externe
  location.assign(link.href);
}, true);

{ // bloc : aucun nom global ajouté à la page de Jellyfin
  // Trois portes vers l'assistant, posées dans les pages de Jellyfin web : fiche d'un titre, lecteur, recherche vide.
// Bouton « Signaler » sur la fiche d'un film, d'une série, d'une saison ou d'un épisode : il ouvre l'assistant sur
  // l'écran de signalement de ce titre. Jellyfin web redessine ses fiches sans prévenir : on repasse à chaque changement.
  function syncReportButton() {
    const row = document.querySelector('.itemDetailPage:not(.hide) .mainDetailButtons');
    if (!row) return;
    let button = row.querySelector('.btnSignaler');
    if (!button) {
      button = document.createElement('button'); // bouton ordinaire : le createElement de Jellyfin web refuse l'option « is »
      button.type = 'button';
      button.className = 'button-flat detailButton emby-button btnSignaler';
      button.title = 'Signaler un problème';
      const icon = document.createElement('span');
      icon.className = 'material-icons detailButton-icon flag';
      icon.setAttribute('aria-hidden', 'true');
      const content = document.createElement('div');
      content.className = 'detailButton-content';
      content.append(icon, 'Signaler'); // libellé écrit : une icône seule ne dit rien à qui ne la connaît pas
      content.style.cssText = 'flex-direction: row; gap: .4em;';
      button.append(content);
      button.style.cssText = 'border-radius: 3em; padding: .6em 1em !important;'; // le thème arrondit en cercle : trop étroit pour un mot
      button.addEventListener('click', () => {
        const id = /[?&]id=([0-9a-f]{32})(?:&|$)/i.exec(location.hash); // la fiche affichée, au moment de l'appui
        if (id) location.assign(`/assistant/#signaler=${id[1]}`);
      });
      row.append(button);
    }
    // seulement là où il y a quelque chose à regarder (pas sur la fiche d'un acteur ni d'un épisode pas encore arrivé)
    button.classList.toggle('hide', !row.querySelector('.btnPlay:not(.hide), .btnReplay:not(.hide)'));
  }

  // Le même signalement depuis le lecteur vidéo, avec le moment de la lecture (« le son se décale à 34:12 »).
  // L'identifiant du titre est celui que Jellyfin web pose sur son bouton « favori » ; rien d'autre n'est lu.
  function syncPlayerButton() {
    const subtitles = document.querySelector('.videoOsdBottom .btnSubtitles');
    if (!subtitles) return;
    const row = subtitles.parentNode;
    let button = row.querySelector('.btnSignalerLecture');
    if (!button) {
      button = document.createElement('button');
      button.type = 'button';
      button.className = 'autoSize paper-icon-button-light btnSignalerLecture';
      button.title = 'Signaler un problème';
      button.setAttribute('aria-label', 'Signaler un problème'); // icône seule, comme les autres boutons du lecteur
      const icon = document.createElement('span');
      icon.className = 'xlargePaperIconButton material-icons flag';
      icon.setAttribute('aria-hidden', 'true');
      button.append(icon);
      button.addEventListener('click', () => {
        const rating = row.querySelector('.btnUserRating');
        const id = /^[0-9a-f]{32}$/i.exec((rating && rating.getAttribute('data-id')) || '');
        const position = document.querySelector('.videoOsdBottom .osdPositionText');
        const at = /^\d{1,2}(?::\d{2}){1,2}$/.exec(position ? position.textContent.trim() : '');
        if (id) location.assign(`/assistant/#signaler=${id[0]}${at ? `&t=${at[0]}` : ''}`);
      });
      row.insertBefore(button, subtitles);
    }
    const rating = row.querySelector('.btnUserRating');
    button.classList.toggle('hide', !(rating && rating.getAttribute('data-id')));
  }

  // Recherche de LA TV sans résultat : un bouton pour demander le titre à l'assistant, qui pré-remplit la demande.
  function syncAskButton() {
    const empty = location.hash.startsWith('#/search') ? document.querySelector('.noItemsMessage') : null;
    if (!empty || empty.querySelector('.btnDemander')) return;
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'raised button-submit emby-button btnDemander';
    button.textContent = 'Demander ce titre à l’Assistant';
    button.style.cssText = 'display: block; margin: 1.5em auto 0; padding: .8em 1.2em;';
    button.addEventListener('click', () => {
      const field = document.querySelector('.searchfields-txtSearch'); // ce qui est écrit au moment de l'appui
      const query = ((field && field.value) || new URLSearchParams(location.hash.split('?')[1] || '').get('query') || '').trim();
      location.assign(`/assistant/${query ? `#demander=${encodeURIComponent(query.slice(0, 80))}` : ''}`);
    });
    empty.append(button);
  }

  let syncing = false;
  const sync = () => { syncReportButton(); syncPlayerButton(); syncAskButton(); };
  new MutationObserver(() => {
    if (syncing) return;
    syncing = true;
    requestAnimationFrame(() => { syncing = false; sync(); });
  }).observe(document.documentElement, {childList: true, subtree: true, attributes: true, attributeFilter: ['class']});
  sync();
}
