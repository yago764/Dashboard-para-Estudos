(function () {
  'use strict';
  var API = String(window.API_URL || '').replace(/\/+$/, '');
  var TK = 'mdz_token';
  var box = document.getElementById('box'), ld = document.getElementById('ld');
  var err = document.getElementById('le'), btn = document.getElementById('bt');

  function getToken() { try { return sessionStorage.getItem(TK); } catch (e) { return null; } }
  function setToken(t) { try { sessionStorage.setItem(TK, t); } catch (e) {} }
  function clearToken() { try { sessionStorage.removeItem(TK); } catch (e) {} }
  function showLogin(msg) { ld.hidden = true; box.hidden = false; err.textContent = msg || ''; document.getElementById('lu').focus(); }

  // Busca o dashboard no backend (só responde com token válido) e o abre.
  function loadApp(token) {
    return fetch(API + '/api/content', { headers: { Authorization: 'Bearer ' + token }, credentials: 'omit' })
      .then(function (r) {
        if (r.status === 401) { clearToken(); showLogin('Sessão expirada. Entre novamente.'); return; }
        if (!r.ok) throw new Error('http');
        return r.text().then(function (html) { document.open(); document.write(html); document.close(); });
      });
  }

  document.getElementById('lf').addEventListener('submit', function (e) {
    e.preventDefault(); err.textContent = ''; btn.disabled = true;
    var body = JSON.stringify({ username: document.getElementById('lu').value.trim(), password: document.getElementById('lp').value });
    fetch(API + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: body, credentials: 'omit' })
      .then(function (r) { return r.json().catch(function () { return {}; }).then(function (d) { return { r: r, d: d }; }); })
      .then(function (x) {
        if (x.r.ok && x.d.token) { document.getElementById('lp').value = ''; setToken(x.d.token); return loadApp(x.d.token); }
        err.textContent = x.d.error || 'Não foi possível entrar.';
      })
      .catch(function () { err.textContent = 'Não consegui falar com o servidor. Tente novamente.'; })
      .then(function () { btn.disabled = false; });
  });

  var t = getToken();
  if (t) { loadApp(t).catch(function () { showLogin('Servidor indisponível no momento.'); }); } else { showLogin(); }
})();
