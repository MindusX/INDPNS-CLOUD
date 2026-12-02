/* INDPNS Cloud — thème clair / sombre / auto.
   Chargé SYNCHRONE dans <head> (aucun flash).
   Choix mémorisé : 'light' | 'dark' | 'system'. Par défaut (aucun choix) : CLAIR. */
(function () {
    'use strict';
    var KEY = 'indpns.theme';
    function get() { try { var v = localStorage.getItem(KEY); return (v === 'dark' || v === 'light' || v === 'system') ? v : 'light'; } catch (e) { return 'light'; } }
    function set(v) { try { localStorage.setItem(KEY, v); } catch (e) {} }
    function systemDark() { return !!(window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches); }
    function effective(choice) { choice = choice || get(); return choice === 'system' ? (systemDark() ? 'dark' : 'light') : choice; }

    function apply() {
        var choice = get(), eff = effective(choice);
        document.documentElement.setAttribute('data-theme', eff);
        var m = document.querySelector('meta[name="theme-color"]');
        if (m) m.setAttribute('content', eff === 'dark' ? '#202124' : '#ffffff');
        var i, list = document.querySelectorAll('[data-theme-set]');
        for (i = 0; i < list.length; i++) {
            var on = list[i].getAttribute('data-theme-set') === choice;
            list[i].setAttribute('aria-pressed', on ? 'true' : 'false');
            list[i].classList.toggle('active', on);
        }
        list = document.querySelectorAll('[data-theme-toggle]');
        for (i = 0; i < list.length; i++) {
            list[i].setAttribute('aria-pressed', eff === 'dark' ? 'true' : 'false');
            list[i].setAttribute('title', eff === 'dark' ? 'Passer en mode clair' : 'Passer en mode sombre');
        }
    }
    apply();

    window.indpnsTheme = {
        set: function (v) { if (v === 'light' || v === 'dark' || v === 'system') { set(v); apply(); } },
        toggle: function () { set(effective() === 'dark' ? 'light' : 'dark'); apply(); },
        get: get,
        effective: effective
    };

    document.addEventListener('click', function (e) {
        var t = e.target.closest ? e.target.closest('[data-theme-set],[data-theme-toggle]') : null;
        if (!t) return;
        e.preventDefault();
        var v = t.getAttribute('data-theme-set');
        if (v) window.indpnsTheme.set(v); else window.indpnsTheme.toggle();
    });
    document.addEventListener('DOMContentLoaded', apply);
    if (window.matchMedia) {
        var mq = matchMedia('(prefers-color-scheme: dark)');
        var h = function () { if (get() === 'system') apply(); };
        if (mq.addEventListener) mq.addEventListener('change', h); else if (mq.addListener) mq.addListener(h);
    }
    window.addEventListener('storage', function (e) { if (e.key === KEY) apply(); });
})();
