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
