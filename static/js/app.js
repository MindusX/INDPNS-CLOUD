/* =============================================================================
   INDPNS AUTH — app.js
   Navigation fluide partagée par toutes les pages connectées :
     - ouverture/fermeture de la barre latérale (mobile) + repli (desktop)
     - barre de progression pendant les changements de page
     - préchargement des liens au survol / au toucher
     - mémorisation du défilement de la barre latérale
     - geste « glisser vers la gauche » pour fermer le menu
   Aucune dépendance. Compatible avec les anciens noms de fonctions
   (toggleSidebar, closeSidebar, toggleAccountSidebar).
   ============================================================================= */
(function () {
    'use strict';

    var MOBILE_BP = 900;
    var sidebar = null, overlay = null, bar = null;

    function $(id) { return document.getElementById(id); }
    function isMobile() { return window.innerWidth <= MOBILE_BP; }

    function safeGet(store, key) { try { return store.getItem(key); } catch (e) { return null; } }
    function safeSet(store, key, val) { try { store.setItem(key, val); } catch (e) {} }

    /* ---------------------------------------------------------------- Sidebar */
    function openSidebar() {
        if (!sidebar) return;
        sidebar.classList.add('open');
        if (overlay) overlay.classList.add('active');
        document.body.classList.add('sidebar-locked');
        var btn = document.querySelector('.top-bar-menu-btn');
        if (btn) btn.setAttribute('aria-expanded', 'true');
    }

    function closeSidebar() {
        if (!sidebar) return;
        sidebar.classList.remove('open');
        if (overlay) overlay.classList.remove('active');
        document.body.classList.remove('sidebar-locked');
        var btn = document.querySelector('.top-bar-menu-btn');
        if (btn) btn.setAttribute('aria-expanded', 'false');
    }

    function toggleSidebar() {
        if (!sidebar) return;
        if (isMobile()) {
            sidebar.classList.contains('open') ? closeSidebar() : openSidebar();
        } else {
            var collapsed = document.body.classList.toggle('sidebar-collapsed');
            safeSet(window.localStorage, 'indpns.sidebar', collapsed ? 'collapsed' : 'open');
        }
    }

    window.toggleSidebar = toggleSidebar;
    window.toggleAccountSidebar = toggleSidebar;   // alias (anciennes pages)
    window.openSidebar = openSidebar;
    window.closeSidebar = closeSidebar;

    /* --------------------------------------------------------- Progress bar */
    function startProgress() {
        if (!bar) return;
        bar.classList.remove('done');
        void bar.offsetWidth;            // reflow pour relancer la transition
        bar.classList.add('active');
    }
    function endProgress() {
        if (!bar) return;
        bar.classList.remove('active');
        bar.classList.add('done');
        setTimeout(function () { bar && bar.classList.remove('done'); }, 600);
    }

    function isInternalNavigation(a, e) {
        if (!a || !a.href) return false;
        if (e && (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey)) return false;
        if (a.target && a.target !== '_self') return false;
        if (a.hasAttribute('download') || a.hasAttribute('data-no-progress')) return false;
        var url;
        try { url = new URL(a.href, window.location.href); } catch (err) { return false; }
        if (url.origin !== window.location.origin) return false;
        if (url.pathname === window.location.pathname && url.search === window.location.search) return false; // ancre / même page
        return true;
    }

    /* ------------------------------------------------------------- Prefetch */
    var prefetched = {};
    // ⚠️ Jamais de préchargement des URLs à effet de bord (déconnexion, OAuth…)
    var NO_PREFETCH = /^\/(logout|oauth|auth|internal|api)(\/|$)/;

    function prefetch(a) {
        if (!a || !a.href || a.hasAttribute('data-no-prefetch')) return;
        var url;
        try { url = new URL(a.href, window.location.href); } catch (e) { return; }
        if (url.origin !== window.location.origin) return;
        if (NO_PREFETCH.test(url.pathname)) return;
        if (url.pathname === window.location.pathname && url.search === window.location.search) return;
        if (prefetched[url.href]) return;
        var conn = navigator.connection;
        if (conn && (conn.saveData || /(^|-)2g$/.test(conn.effectiveType || ''))) return;
        prefetched[url.href] = true;
        var l = document.createElement('link');
        l.rel = 'prefetch';
        l.href = url.href;
        l.as = 'document';
        document.head.appendChild(l);
    }

    /* ----------------------------------------------------------------- Init */
    document.addEventListener('DOMContentLoaded', function () {
        sidebar = $('account-sidebar');
        overlay = $('sidebar-overlay');
        bar     = $('nav-progress');

        // Icônes Lucide (si la lib est chargée)
        if (window.lucide && typeof window.lucide.createIcons === 'function') {
            try { window.lucide.createIcons(); } catch (e) {}
        }

        // Repli desktop mémorisé
        if (!isMobile() && safeGet(window.localStorage, 'indpns.sidebar') === 'collapsed') {
            document.body.classList.add('sidebar-collapsed');
        }

        // Défilement de la barre latérale : restaure puis centre le lien actif
        if (sidebar) {
            var saved = parseInt(safeGet(window.sessionStorage, 'indpns.sidebar.scroll'), 10);
            if (!isNaN(saved)) sidebar.scrollTop = saved;
            var active = sidebar.querySelector('.account-nav-item.active');
            if (active) {
                var top = active.offsetTop, h = active.offsetHeight, vh = sidebar.clientHeight;
                if (top < sidebar.scrollTop || top + h > sidebar.scrollTop + vh) {
                    sidebar.scrollTop = Math.max(0, top - vh / 2 + h / 2);
                }
            }
            sidebar.addEventListener('scroll', function () {
                safeSet(window.sessionStorage, 'indpns.sidebar.scroll', String(sidebar.scrollTop));
            }, { passive: true });
        }

        // Clic sur un lien de la barre latérale → ferme le menu (mobile)
        document.querySelectorAll('.account-nav-item').forEach(function (link) {
            link.addEventListener('click', function () {
                if (isMobile()) setTimeout(closeSidebar, 120);
            });
        });

        // Progression sur tout lien interne
        document.addEventListener('click', function (e) {
            var a = e.target.closest && e.target.closest('a');
            if (isInternalNavigation(a, e)) startProgress();
        });

        // Soumission de formulaire → progression
        document.addEventListener('submit', function (e) {
            if (!e.defaultPrevented) startProgress();
        });

        // Préchargement au survol / au toucher
        var hoverTimer = null;
        document.addEventListener('mouseover', function (e) {
            var a = e.target.closest && e.target.closest('a');
            if (!a) return;
            clearTimeout(hoverTimer);
            hoverTimer = setTimeout(function () { prefetch(a); }, 65);
        }, { passive: true });
        document.addEventListener('mouseout', function () { clearTimeout(hoverTimer); }, { passive: true });
        document.addEventListener('touchstart', function (e) {
            var a = e.target.closest && e.target.closest('a');
            if (a) prefetch(a);
        }, { passive: true });

        // Recherche : touche « / » + filtre du menu latéral
        var search = document.getElementById('global-search');
        if (search) {
            document.addEventListener('keydown', function (e) {
                var t = (document.activeElement || {}).tagName;
                if (e.key === '/' && t !== 'INPUT' && t !== 'TEXTAREA' && t !== 'SELECT') { e.preventDefault(); search.focus(); }
            });
            search.addEventListener('input', function () {
                var q = search.value.trim().toLowerCase();
                document.querySelectorAll('.account-nav-item').forEach(function (a) {
                    a.style.display = (!q || a.textContent.toLowerCase().indexOf(q) !== -1) ? '' : 'none';
                });
            });
        }

        // Esc ferme le menu
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape') closeSidebar();
        });

        // Geste : glisser vers la gauche pour fermer
        var sx = null, sy = null;
        if (sidebar) {
            sidebar.addEventListener('touchstart', function (e) {
                sx = e.touches[0].clientX; sy = e.touches[0].clientY;
            }, { passive: true });
            sidebar.addEventListener('touchend', function (e) {
                if (sx === null) return;
                var dx = e.changedTouches[0].clientX - sx;
                var dy = Math.abs(e.changedTouches[0].clientY - sy);
                if (dx < -60 && dy < 50) closeSidebar();
                sx = sy = null;
            }, { passive: true });
        }

        // Redimensionnement : on réinitialise l'état mobile
        window.addEventListener('resize', function () {
            if (!isMobile()) closeSidebar();
        });
    });

    // Retour arrière (bfcache) : on cache la barre de progression
    window.addEventListener('pageshow', function () { endProgress(); closeSidebar(); });
    window.addEventListener('load', endProgress);
})();
