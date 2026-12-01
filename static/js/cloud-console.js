/* INDPNS Cloud Console: lightweight progressive enhancements. */
document.addEventListener('keydown', function (event) {
  if (event.key === '/' && !['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement.tagName)) {
    event.preventDefault();
    const target = document.querySelector('.top-search');
    if (target) target.setAttribute('aria-label', 'Recherche bientôt disponible');
  }
});
