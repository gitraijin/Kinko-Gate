// Kinko Gate session bar: who is logged in, how long the session still runs, log out.
// Include on a protected page with
//   <script src="/_gate/static/bar.js" defer></script>
// It renders into an element with data-kinko-gate if the page has one, else as a
// small floating pill. When the session ends (time up, ended in the signer app,
// logged out elsewhere) it sends the page to the login.
(() => {
  if (window.__kinkoGateBar) return;
  window.__kinkoGateBar = true;
  const RENEW_MS = 120000;
  let end = 0, skew = 0, follows = false, timer = 0, left = false;

  const here = () => location.pathname + location.search + location.hash;
  const login = () => {
    if (left) return;
    left = true;
    location.href = '/_gate/login?rd=' + encodeURIComponent(here());
  };

  const css = document.createElement('link');
  css.rel = 'stylesheet';
  css.href = '/_gate/static/bar.css';
  document.head.appendChild(css);

  const el = document.createElement('div');
  el.className = 'kg-bar';
  el.hidden = true;
  el.innerHTML =
    '<span class="kg-mark" aria-hidden="true"></span>' +
    '<span class="kg-name"></span><span class="kg-time" title="Session ends"></span>' +
    '<a class="kg-admin" href="/_gate/admin" hidden>Admin</a><a class="kg-out" href="/_gate/logout">Log out</a>';
  const slot = document.querySelector('[data-kinko-gate]');
  if (slot) {
    el.classList.add('kg-inline');
    slot.appendChild(el);
  } else {
    el.classList.add('kg-float');
    document.body.appendChild(el);
  }
  const $ = (c) => el.querySelector(c);
  $('.kg-out').addEventListener('click', (e) => {
    e.preventDefault();
    left = true;
    location.href = '/_gate/logout?rd=' + encodeURIComponent(here());
  });

  const fmt = (s) => {
    if (s >= 3600) return Math.floor(s / 3600) + ' h ' + String(Math.floor((s % 3600) / 60)).padStart(2, '0') + ' min';
    return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0');
  };

  const tick = () => {
    const s = Math.floor((end * 1000 - (Date.now() + skew)) / 1000);
    if (s <= 0) return login();
    $('.kg-time').textContent = fmt(s);
    el.classList.toggle('kg-soon', s <= 300);
    el.title = s <= 300 && follows ? 'Session ends soon. Extend it in your signer app (Kinko).' : '';
  };

  const apply = (sess) => {
    if (!sess) return login();
    end = sess.expires;
    follows = !!sess.follows;
    skew = sess.now * 1000 - Date.now();
    $('.kg-name').textContent = sess.name;
    $('.kg-admin').hidden = !sess.admin;
    if (sess.admin_url) $('.kg-admin').href = sess.admin_url;
    el.hidden = false;
    tick();
    if (!timer) timer = setInterval(tick, 1000);
  };

  const call = (url, opt) =>
    fetch(url, Object.assign({ credentials: 'same-origin', cache: 'no-store' }, opt)).then((r) => {
      if (r.status === 401) return { session: null };
      return r.ok ? r.json() : Promise.reject(r.status);
    });

  const renew = () => call('/_gate/api/renew', { method: 'POST' }).then((j) => apply(j.session), () => {});

  call('/_gate/api/info').then((j) => {
    if (!j.protected) return; // gate protection off for this host: nothing to show
    if (j.theme) el.dataset.kgTheme = j.theme;
    apply(j.session);
    if (!j.session) return;
    renew();
    setInterval(() => document.visibilityState === 'visible' && renew(), RENEW_MS);
    document.addEventListener('visibilitychange', () => document.visibilityState === 'visible' && renew());
  }, () => {});
})();
