// Kinko Gate web admin: users, groups, and which groups may use which service.
// The page edits a draft; "Save" sends it whole and the change is approved in
// the admin's signer app.
(() => {
  const $ = (s, el = document) => el.querySelector(s);
  const h = (tag, props = {}, ...kids) => {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else if (v !== undefined && v !== null && v !== false) el.setAttribute(k, v === true ? '' : v);
    }
    for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) el.append(kid);
    return el;
  };

  let view = null; // last answer of the server
  let draft = null; // { users, groups, services, ssh }
  let saved = ''; // JSON of the draft as saved
  let busy = false;

  const api = async (method, url, body) => {
    const opt = { method, credentials: 'same-origin', cache: 'no-store', headers: {} };
    if (body !== undefined) {
      opt.headers['Content-Type'] = 'application/json';
      opt.headers['X-Kinko-Gate'] = 'admin';
      opt.body = JSON.stringify(body);
    }
    const r = await fetch(url, opt);
    if (r.status === 401) {
      location.href = '/_gate/login?rd=' + encodeURIComponent('/_gate/admin');
      throw new Error('not logged in');
    }
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || 'Error ' + r.status);
    return j;
  };

  const fromView = (v) => ({
    users: v.users.map((u) => ({ name: u.name, npub: u.npub, roles: [...(u.groups || [])].sort() })),
    groups: v.groups.map((g) => ({ name: g.name, description: g.description || '' })),
    services: Object.fromEntries(Object.entries(v.service_groups || {}).map(([k, g]) => [k, [...(g || [])].sort()])),
    ssh: Object.fromEntries(Object.entries(v.ssh_groups || {}).map(([k, g]) => [k, [...(g || [])].sort()])),
    theme: v.theme,
  });

  const load = (v) => {
    view = v;
    draft = fromView(v);
    saved = JSON.stringify(draft);
    render();
  };

  const toast = (text) => {
    const t = $('#toast');
    t.textContent = text;
    t.hidden = false;
    clearTimeout(toast.t);
    toast.t = setTimeout(() => (t.hidden = true), 3500);
  };

  const short = (npub) => npub.slice(0, 12) + '…' + npub.slice(-6);
  const ago = (ts) => {
    if (!ts) return '';
    const s = Date.now() / 1000 - ts;
    if (s < 3600) return Math.max(1, Math.round(s / 60)) + ' min ago';
    if (s < 86400) return Math.round(s / 3600) + ' h ago';
    return Math.round(s / 86400) + ' d ago';
  };
  const groupNames = () => draft.groups.map((g) => g.name);
  const isAdminGroup = (g) => view.admin_groups.includes(g);
  const savedUsers = () => JSON.parse(saved).users;

  const chips = (selected, names, onToggle, labels = {}) =>
    h(
      'div',
      { class: 'chips' },
      names.map((n) =>
        h('button', {
          type: 'button',
          class: 'chip',
          'aria-pressed': String(selected.includes(n)),
          text: labels[n] || n,
          onclick: () => onToggle(n),
        }),
      ),
    );

  const toggle = (list, n) => {
    const i = list.indexOf(n);
    if (i >= 0) list.splice(i, 1);
    else list.push(n);
    list.sort();
  };

  // ---------------------------------------------------------------- users

  const renderUsers = () => {
    const box = $('#users');
    const q = $('#filter').value.trim().toLowerCase();
    const live = Object.fromEntries(view.users.map((u) => [u.npub, u]));
    const before = Object.fromEntries(savedUsers().map((u) => [u.npub, JSON.stringify(u)]));
    const list = draft.users.filter((u) => !q || u.name.toLowerCase().includes(q) || u.npub.includes(q) || u.roles.some((r) => r.includes(q)));
    box.replaceChildren(
      ...list.map((u) => {
        const info = live[u.npub];
        const me = u.npub === view.my_npub;
        const changed = before[u.npub] !== JSON.stringify(u);
        const status = h('div', { class: 'status' });
        if (!info) status.append(h('span', { text: 'new: pairs on first login' }));
        else {
          status.append(
            h('span', {}, h('span', { class: 'dot' + (info.online ? ' on' : info.paired ? ' paired' : '') }), info.online ? 'Signer online' : info.paired ? 'Signer paired' : 'No signer paired yet'),
          );
          if (info.paired && info.last_used) status.append(h('span', { text: 'last used ' + ago(info.last_used) }));
          if (info.sessions)
            status.append(
              h(
                'span',
                {},
                info.sessions + (info.sessions === 1 ? ' browser session ' : ' browser sessions '),
                h('button', { type: 'button', class: 'btn ghost tiny', text: 'End', onclick: () => endSessions(u) }),
              ),
            );
        }
        return h(
          'div',
          { class: 'card user' + (changed ? ' changed' : '') },
          h('div', { class: 'avatar', text: (u.name || '?')[0] }),
          h(
            'div',
            {},
            h(
              'div',
              { class: 'name' },
              h('input', {
                value: u.name,
                size: Math.max(6, u.name.length + 1),
                maxlength: 40,
                'aria-label': 'Name',
                spellcheck: 'false',
                onchange: (e) => {
                  u.name = e.target.value.trim();
                  render();
                },
              }),
              me && h('span', { class: 'tag you', text: 'you' }),
              !info && h('span', { class: 'tag', text: 'unsaved' }),
            ),
            h(
              'div',
              { class: 'npub' },
              h('span', { title: u.npub, text: short(u.npub) }),
              h('button', {
                type: 'button',
                text: 'copy',
                onclick: () => navigator.clipboard?.writeText(u.npub).then(() => toast('npub copied')),
              }),
            ),
            status,
          ),
          h(
            'div',
            { class: 'actions' },
            h('button', {
              type: 'button',
              class: 'btn danger tiny',
              text: 'Remove',
              disabled: me,
              title: me ? 'You cannot remove yourself' : '',
              onclick: () => {
                if (!confirm('Remove ' + u.name + '? Their sessions and signer pairing end when you save.')) return;
                draft.users = draft.users.filter((x) => x !== u);
                render();
              },
            }),
          ),
          h(
            'div',
            { class: 'chips span' },
            chips(u.roles, groupNames(), (n) => {
              toggle(u.roles, n);
              render();
            }),
          ),
        );
      }),
    );
    if (!list.length) box.append(h('div', { class: 'empty', text: q ? 'No user matches.' : 'No users yet.' }));
  };

  const endSessions = async (u) => {
    if (!confirm('End all browser sessions of ' + u.name + '?')) return;
    try {
      const v = await api('POST', '/_gate/api/admin/end-sessions', { npub: u.npub });
      view = v;
      render();
      toast('Sessions of ' + u.name + ' ended');
    } catch (e) {
      alert(e.message);
    }
  };

  // ---------------------------------------------------------------- groups

  const renderGroups = () => {
    const box = $('#groups');
    const labels = {};
    for (const s of view.services) labels[s.host] = (s.name || s.host) + (s.machine ? ' · ' + s.machine : '');
    const sshLabels = {};
    for (const s of view.ssh) sshLabels[s.host] = 'SSH ' + s.host;
    box.replaceChildren(
      ...draft.groups.map((g) => {
        const members = draft.users.filter((u) => u.roles.includes(g.name)).map((u) => u.name);
        const services = view.services.map((s) => s.host).filter((host) => (draft.services[host] || []).includes(g.name));
        const ssh = view.ssh.map((s) => s.host).filter((host) => (draft.ssh[host] || []).includes(g.name));
        return h(
          'div',
          { class: 'card group' },
          h(
            'div',
            { class: 'group-head' },
            h('h3', { text: g.name }),
            isAdminGroup(g.name) && h('span', { class: 'tag you', text: 'admin: manages users' }),
            h('input', {
              value: g.description,
              placeholder: 'Description',
              maxlength: 200,
              onchange: (e) => {
                g.description = e.target.value.trim();
                render();
              },
            }),
            h('button', {
              type: 'button',
              class: 'btn danger tiny',
              text: 'Remove',
              disabled: isAdminGroup(g.name),
              onclick: () => {
                if (members.length && !confirm('Remove group ' + g.name + '? ' + members.length + ' member(s) lose it.')) return;
                draft.groups = draft.groups.filter((x) => x !== g);
                for (const u of draft.users) u.roles = u.roles.filter((r) => r !== g.name);
                for (const m of [draft.services, draft.ssh]) for (const k of Object.keys(m)) m[k] = m[k].filter((r) => r !== g.name);
                render();
              },
            }),
          ),
          h(
            'div',
            { class: 'members' },
            members.length ? h('span', {}, members.length + ' member' + (members.length === 1 ? '' : 's') + ': ', h('b', { text: members.join(', ') })) : 'No members',
          ),
          h(
            'div',
            {},
            h('span', { class: 'label', text: 'May use' }),
            chips(
              [...services, ...ssh.map((x) => 'ssh:' + x)],
              [...view.services.map((s) => s.host), ...view.ssh.map((s) => 'ssh:' + s.host)],
              (key) => {
                const [m, host] = key.startsWith('ssh:') ? [draft.ssh, key.slice(4)] : [draft.services, key];
                m[host] = m[host] || [];
                toggle(m[host], g.name);
                render();
              },
              { ...labels, ...Object.fromEntries(Object.entries(sshLabels).map(([k, v]) => ['ssh:' + k, v])) },
            ),
          ),
        );
      }),
    );
  };

  // ---------------------------------------------------------------- design

  const THEMES = {
    kinko: ['Kinko', 'Gold on dark brown, the default'],
    raijin: ['Raijin', 'Night blue with lightning yellow'],
    light: ['Light', 'Bright and calm'],
    read: ['Read', 'Warm paper with a serif font'],
    fujin: ['Fujin', 'Purple, like the Fujin apps'],
    sakura: ['Sakura', 'Light pink'],
    ocean: ['Ocean', 'Deep sea with cyan'],
    cyber: ['Cyber', 'Neon on black'],
  };

  // Each card carries data-theme itself, so it shows that design's colours.
  const renderDesign = () => {
    $('#themes').replaceChildren(
      ...(view.themes || Object.keys(THEMES)).map((t) => {
        const [name, text] = THEMES[t] || [t, ''];
        return h(
          'button',
          {
            type: 'button',
            class: 'theme',
            'data-theme': t,
            'aria-pressed': String(draft.theme === t),
            onclick: () => {
              draft.theme = t;
              render();
            },
          },
          h('span', { class: 'theme-demo' }, h('span', { class: 'mark' }), h('span', { class: 'theme-btn', text: 'Log in' }), h('span', { class: 'theme-line' })),
          h('span', { class: 'theme-name', text: name }),
          h('span', { class: 'theme-text', text }),
        );
      }),
    );
  };

  // ---------------------------------------------------------------- page

  const render = () => {
    $('#n-users').textContent = draft.users.length;
    $('#n-groups').textContent = draft.groups.length;
    $('#source').textContent = view.managed
      ? 'Managed here' + (view.updated ? ', last change ' + new Date(view.updated).toLocaleString() + (view.updated_by ? ' by ' + view.updated_by : '') : '') + '. Changes are approved in your signer app.'
      : 'Users and groups still come from config.json. The first save moves them here (access.json); after that config.json users are ignored. Changes are approved in your signer app.';
    if (view.ignored_config_users)
      $('#source').textContent +=
        ' Note: config.json still lists ' + view.ignored_config_users + ' user(s); they are ignored. Remove them there to avoid confusion.';
    renderUsers();
    renderGroups();
    renderDesign();
    document.documentElement.dataset.theme = draft.theme; // preview until saved or discarded
    const nc = $('[data-chips="new-user"]');
    const sel = newUserRoles;
    nc.replaceChildren(
      chips(sel, groupNames(), (n) => {
        toggle(sel, n);
        render();
      }),
    );
    const dirty = JSON.stringify(draft) !== saved;
    const bar = $('#savebar');
    if (!busy) {
      bar.hidden = !dirty;
      bar.classList.remove('wait');
      $('#save-text').className = '';
      $('#save-text').textContent = 'Unsaved changes';
    }
  };
  const newUserRoles = [];

  const save = async () => {
    busy = true;
    const bar = $('#savebar');
    bar.classList.add('wait');
    $('#save-text').className = '';
    $('#save-text').textContent = 'Approve the change in your signer app…';
    $('#save').disabled = $('#discard').disabled = true;
    try {
      const v = await api('PUT', '/_gate/api/admin', draft);
      busy = false;
      load(v);
      toast('Saved');
    } catch (e) {
      busy = false;
      bar.classList.remove('wait');
      $('#save-text').className = 'error';
      $('#save-text').textContent = e.message;
    } finally {
      $('#save').disabled = $('#discard').disabled = false;
    }
  };

  const form = (id, onSubmit) => {
    const f = $(id);
    f.addEventListener('submit', (e) => {
      e.preventDefault();
      const err = onSubmit(Object.fromEntries(new FormData(f)));
      $('[data-error]', f).textContent = err || '';
      if (!err) {
        f.reset();
        f.hidden = true;
        render();
      }
    });
    $('[data-cancel]', f).addEventListener('click', () => {
      f.reset();
      f.hidden = true;
    });
    return f;
  };

  const init = async () => {
    for (const b of document.querySelectorAll('.tabs button'))
      b.addEventListener('click', () => {
        for (const x of document.querySelectorAll('.tabs button')) x.setAttribute('aria-selected', String(x === b));
        $('#tab-users').hidden = b.dataset.tab !== 'users';
        $('#tab-groups').hidden = b.dataset.tab !== 'groups';
        $('#tab-design').hidden = b.dataset.tab !== 'design';
      });
    $('#filter').addEventListener('input', renderUsers);
    const nu = form('#new-user', (d) => {
      const name = d.name.trim();
      const npub = d.npub.trim();
      if (!/^npub1[02-9ac-hj-np-z]{58}$/.test(npub)) return 'That is not an npub (npub1… with 63 characters).';
      if (draft.users.some((u) => u.npub === npub)) return 'This npub already belongs to ' + draft.users.find((u) => u.npub === npub).name + '.';
      if (draft.users.some((u) => u.name.toLowerCase() === name.toLowerCase())) return 'This name is taken.';
      draft.users.push({ name, npub, roles: [...newUserRoles].sort() });
      newUserRoles.length = 0;
      return '';
    });
    $('#add-user').addEventListener('click', () => {
      nu.hidden = false;
      $('input', nu).focus();
    });
    const ng = form('#new-group', (d) => {
      const name = d.name.trim();
      if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(name)) return 'Lowercase letters, digits, - and _ only.';
      if (draft.groups.some((g) => g.name === name)) return 'This group exists.';
      draft.groups.push({ name, description: d.description.trim() });
      draft.groups.sort((a, b) => a.name.localeCompare(b.name));
      return '';
    });
    $('#add-group').addEventListener('click', () => {
      ng.hidden = false;
      $('input', ng).focus();
    });
    $('#save').addEventListener('click', save);
    $('#discard').addEventListener('click', () => {
      draft = JSON.parse(saved);
      render();
    });
    window.addEventListener('beforeunload', (e) => {
      if (draft && JSON.stringify(draft) !== saved) e.preventDefault();
    });
    try {
      const v = await api('GET', '/_gate/api/admin');
      $('#gate-name').textContent = v.name;
      $('#me').textContent = v.me;
      $('#loading').hidden = true;
      $('#app').hidden = false;
      load(v);
    } catch (e) {
      $('#loading').hidden = true;
      $('#fatal').textContent = e.message === 'only admins may manage users' ? 'Only members of an admin group may manage users.' : e.message;
      $('#fatal').hidden = false;
    }
  };
  init();
})();
