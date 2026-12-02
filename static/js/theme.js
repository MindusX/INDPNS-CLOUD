/* INDPNS Cloud — thème clair/sombre. Chargé SYNCHRONE dans <head> (pas de flash). */
(function () {
    'use strict';
    var KEY = 'indpns.theme';
    function get() { try { return localStorage.getItem(KEY); } catch (e) { return null; } }
    function set(v) { try { v ? localStorage.setItem(KEY, v) : localStorage.removeItem(KEY); } catch (e) {} }
    function systemDark() { return !!(window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches); }
    function effective() { var t = get(); return t === 'dark' || t === 'light' ? t : (systemDark() ? 'dark' : 'light'); }
    function apply(t) {
        var root = document.documentElement;
        if (t === 'dark' || t === 'light') root.setAttribute('data-theme', t); else root.removeAttribute('data-theme');
        var eff = effective();
        var m = document.querySelector('meta[name="theme-color"]');
        if (m) m.setAttribute('content', eff === 'dark' ? '#202124' : '#ffffff');
        var btns = document.querySelectorAll('[data-theme-toggle]');
        for (var i = 0; i < btns.length; i++) {
            btns[i].setAttribute('aria-pressed', eff === 'dark' ? 'true' : 'false');
            btns[i].setAttribute('title', eff === 'dark' ? 'Passer en mode clair' : 'Passer en mode sombre');
        }
    }
    apply(get());   // immédiat, avant le rendu

    window.indpnsTheme = {
        toggle: function () { var n = effective() === 'dark' ? 'light' : 'dark'; set(n); apply(n); },
        set: function (v) { set(v); apply(v); },
        get: effective
    };

    document.addEventListener('click', function (e) {
        var b = e.target.closest ? e.target.closest('[data-theme-toggle]') : null;
        if (b) { e.preventDefault(); window.indpnsTheme.toggle(); }
    });
    document.addEventListener('DOMContentLoaded', function () { apply(get()); });
    if (window.matchMedia) {
        var mq = matchMedia('(prefers-color-scheme: dark)');
        var h = function () { if (!get()) apply(null); };
        if (mq.addEventListener) mq.addEventListener('change', h); else if (mq.addListener) mq.addListener(h);
    }
    // synchronisation entre onglets
    window.addEventListener('storage', function (e) { if (e.key === KEY) apply(get()); });
})();
