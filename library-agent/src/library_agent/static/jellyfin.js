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

  let reportSync = false;
  new MutationObserver(() => {
    if (reportSync) return;
    reportSync = true;
    requestAnimationFrame(() => { reportSync = false; syncReportButton(); });
  }).observe(document.documentElement, {childList: true, subtree: true, attributes: true, attributeFilter: ['class']});
  syncReportButton();
}
