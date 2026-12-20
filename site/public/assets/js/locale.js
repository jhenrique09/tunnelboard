// Sends a first-time visitor of the default-language page to the page in
// their language.
//
// This is a classic script loaded in <head> on the default page only, so it
// runs before anything is painted and a translated page never bounces back.
// Its tag carries the available pages: data-locales='{"en":"./","pt-BR":"pt-br/"}'.
//
// The rules, in order:
//   1. A language picked in the menu (stored by main.js) always wins.
//   2. A visitor who arrived from another page of this site is left alone.
//   3. Otherwise the browser's languages decide, most preferred first: an
//      exact tag match, then the same primary language ("pt-PT" finds "pt-BR").
(function () {
  'use strict';

  var STORAGE_KEY = 'tunnelboard.locale';

  function matchLocale(preferred, available) {
    for (var i = 0; i < preferred.length; i += 1) {
      var wanted = String(preferred[i] || '').toLowerCase();
      if (!wanted) continue;
      var primary = wanted.split('-')[0];
      var sameLanguage = null;
      for (var j = 0; j < available.length; j += 1) {
        var candidate = available[j].toLowerCase();
        if (candidate === wanted) return available[j];
        if (sameLanguage === null && candidate.split('-')[0] === primary) sameLanguage = available[j];
      }
      if (sameLanguage !== null) return sameLanguage;
    }
    return null;
  }

  function storedLocale() {
    try {
      return window.localStorage.getItem(STORAGE_KEY);
    } catch (error) {
      return null;
    }
  }

  function cameFromThisSite() {
    try {
      return Boolean(document.referrer) && new URL(document.referrer).origin === window.location.origin;
    } catch (error) {
      return false;
    }
  }

  var script = document.currentScript;
  if (!script) return;

  var targets;
  try {
    targets = JSON.parse(script.getAttribute('data-locales') || '{}');
  } catch (error) {
    return;
  }
  var available = Object.keys(targets);
  var current = document.documentElement.lang;

  var stored = storedLocale();
  var wanted = null;
  if (stored !== null && available.indexOf(stored) !== -1) {
    wanted = stored;
  } else if (!cameFromThisSite()) {
    wanted = matchLocale(navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language], available);
  }

  if (wanted === null || wanted === current) return;
  window.location.replace(targets[wanted] + window.location.search + window.location.hash);
})();
