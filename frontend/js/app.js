(() => {
  const { api, esc, fmtBytes, fmtRate, fmtUptime, toast, WebTerminal, initQuickShell, VpnManager } = window.GV;

  const $ = (q) => document.querySelector(q);
  const all = (q) => document.querySelectorAll(q);

  let activeTab = 'overview';
  let overviewTimer = null;
  let logsTimer = null;
  let currentLogSource = 'system';
  let lastServicesCache = [];

  // ---------- Confirmation Modal ----------
  function confirmAction(title, desc, danger = false) {
    return new Promise((resolve) => {
      const dlg = $('#confirm-dialog');
      const okBtn = $('#confirm-ok');
      $('#confirm-title').textContent = title;
      $('#confirm-desc').textContent = desc;
      okBtn.className = danger ? 'pill sm danger' : 'pill sm';

      const cleanup = (val) => {
        okBtn.onclick = null;
        dlg.oncancel = null;
        dlg.querySelectorAll('[data-close]').forEach((b) => (b.onclick = null));
        if (dlg.open) dlg.close();
        resolve(val);
      };

      okBtn.onclick = () => cleanup(true);
      dlg.oncancel = (e) => {
        e.preventDefault();
        cleanup(false);
      };
      dlg.querySelectorAll('[data-close]').forEach((b) => (b.onclick = () => cleanup(false)));
      dlg.showModal();
    });
  }

  // Generic dialog backdrop close
  all('dialog').forEach((dlg) => {
    dlg.querySelectorAll('[data-close]').forEach((b) => {
      if (dlg.id !== 'confirm-dialog') b.addEventListener('click', () => dlg.close());
    });
    dlg.addEventListener('click', (e) => {
      if (e.target === dlg && dlg.id !== 'confirm-dialog') dlg.close();
    });
  });

  // ---------- Sparkline SVG generator ----------
  function sparkSvg(values, stroke = '#171718', fill = 'rgba(23,23,24,0.08)', maxOverride = null) {
    const pts = values && values.length >= 2 ? values : [0, 0];
    const w = 240;
    const h = 44;
    const maxVal = maxOverride !== null ? maxOverride : Math.max(1, ...pts) * 1.15;
    const step = w / (pts.length - 1);
    const coords = pts.map((v, i) => {
      const x = (i * step).toFixed(1);
      const y = (h - Math.min(1, Math.max(0, v / maxVal)) * (h - 6) - 3).toFixed(1);
      return [x, y];
    });
    const linePath = coords.map((c, i) => `${i === 0 ? 'M' : 'L'}${c[0]},${c[1]}`).join(' ');
    const areaPath = `${linePath} L${w},${h} L0,${h} Z`;
    return `
      <svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">
        <path d="${areaPath}" fill="${fill}" />
        <path d="${linePath}" fill="none" stroke="${stroke}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" />
      </svg>`;
  }

  // ---------- Connection Status Binding ----------
  api.onState((state, detail, baseUrl) => {
    const probe = $('#tunnel-probe');
    if (probe) {
      probe.dataset.state = state === 'reconnecting' ? 'checking' : state;
      $('#tunnel-probe-text').textContent = detail || state;
    }
    const badge = $('#conn-badge');
    if (badge) {
      badge.dataset.state = state === 'checking' ? 'reconnecting' : state;
      $('#conn-badge-text').textContent =
        state === 'online' ? 'Онлайн' : state === 'offline' ? 'Офлайн' : 'Поиск туннеля...';
    }
    const ep = $('#settings-active-endpoint');
    if (ep) {
      ep.textContent = baseUrl || 'Туннель не определён';
    }
  });

  // ---------- Initialize sub-modules ----------
  const terminal = new WebTerminal();
  const quickShell = initQuickShell(() => switchTab('terminal'));
  const vpn = new VpnManager(confirmAction);
  const rescue = window.GV.RescueManager ? new window.GV.RescueManager() : null;

  async function syncRescueSettings() {
    if (!rescue) return;
    try {
      const info = await api.get('/api/rescue/info');
      if (info && info.gist_id) {
        rescue.syncGistIdFromServer(info.gist_id);
        const el = $('#settings-rescue-gist');
        if (el) {
          el.textContent = info.has_secret
            ? `${info.gist_id} · Активен ✓`
            : `${info.gist_id} · Задай Rescue-пароль ниже`;
          el.dataset.gistId = info.gist_id;
        }
      }
    } catch {}
  }

  // ---------- Auth Flow ----------
  async function showAuth() {
    clearInterval(overviewTimer);
    clearInterval(logsTimer);
    terminal.disconnect();
    $('#app-view').hidden = true;
    $('#auth-view').hidden = false;
    $('#settings-password-section').hidden = true;
    const rs = $('#settings-rescue-section');
    if (rs) rs.hidden = true;
    $('#login-user').value = api.username;
    await api.resolveEndpoint(false);
  }

  async function showApp() {
    $('#auth-view').hidden = true;
    $('#app-view').hidden = false;
    $('#settings-password-section').hidden = false;
    const rs = $('#settings-rescue-section');
    if (rs) rs.hidden = false;
    window.scrollTo(0, 0);
    syncRescueSettings();
    const hashTab = (location.hash || '#overview').replace('#', '');
    const validTabs = ['overview', 'vpn', 'services', 'logs', 'network', 'terminal'];
    switchTab(validTabs.includes(hashTab) ? hashTab : 'overview');
  }

  api._onUnauthorized = () => {
    toast('Сессия истекла — войдите снова', 'err');
    showAuth();
  };

  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const errBox = $('#login-error');
    const submitBtn = $('#login-submit');
    errBox.hidden = true;
    submitBtn.disabled = true;
    try {
      const username = $('#login-user').value.trim();
      const password = $('#login-pass').value;
      const remember = $('#login-remember').checked;
      const res = await api.post('/api/auth/login', { username, password, remember }, { noAuth: true });
      api.setToken(res.token, remember);
      api.setUsername(res.username);
      $('#login-pass').value = '';
      await showApp();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.hidden = false;
    } finally {
      submitBtn.disabled = false;
    }
  });

  $('#tunnel-reprobe').addEventListener('click', () => api.resolveEndpoint(true));

  $('#logout-btn').addEventListener('click', async () => {
    try {
      await api.post('/api/auth/logout', {});
    } catch {}
    api.setToken('');
    showAuth();
  });

  // ---------- Settings & Password Modal ----------
  function openSettings() {
    $('#settings-active-endpoint').textContent = api.baseUrl || 'Автопоиск не выполнен';
    $('#settings-custom-url').value = api.customUrl;
    $('#pw-msg').hidden = true;
    if (!$('#app-view').hidden) {
      syncRescueSettings();
    }
    $('#settings-dialog').showModal();
  }

  $('#auth-endpoint-btn').addEventListener('click', openSettings);
  $('#settings-btn').addEventListener('click', openSettings);

  $('#settings-dialog').querySelectorAll('[data-open-rescue]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const sd = $('#settings-dialog');
      if (sd && sd.open) sd.close();
    });
  });

  $('#settings-copy-rescue-gist')?.addEventListener('click', async () => {
    const el = $('#settings-rescue-gist');
    const val = ((el && el.dataset.gistId) || (el && el.textContent) || '').trim();
    if (!val || val === '—') return;
    try {
      await navigator.clipboard.writeText(val);
      toast('Rescue Gist ID скопирован', 'ok');
    } catch {
      toast(val);
    }
  });

  $('#rescue-secret-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const inp = $('#settings-rescue-secret');
    const val = (inp?.value || '').trim();
    if (val.length < 8) {
      toast('Rescue-пароль должен быть не короче 8 символов', 'err');
      return;
    }
    try {
      const res = await api.post('/api/rescue/secret', { rescue_secret: val });
      inp.value = '';
      toast(res.message || 'Rescue-пароль сохранён', 'ok');
      syncRescueSettings();
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  $('#settings-save-url').addEventListener('click', async () => {
    const val = $('#settings-custom-url').value.trim();
    api.setCustomUrl(val);
    await api.resolveEndpoint(true);
    toast(api.baseUrl ? `Подключено: ${api.baseUrl}` : 'Не удалось подключиться', api.baseUrl ? 'ok' : 'err');
  });

  $('#settings-reset-url').addEventListener('click', async () => {
    $('#settings-custom-url').value = '';
    api.setCustomUrl('');
    await api.resolveEndpoint(true);
    toast('Включён автопоиск туннеля из Gist', 'ok');
  });

  $('#password-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const msg = $('#pw-msg');
    msg.hidden = true;
    try {
      const res = await api.post('/api/auth/password', {
        current_password: $('#pw-current').value,
        new_password: $('#pw-new').value,
      });
      api.setToken(res.token, true);
      $('#pw-current').value = '';
      $('#pw-new').value = '';
      msg.className = 'inline-error ok';
      msg.textContent = res.message;
      msg.hidden = false;
      toast('Пароль обновлён', 'ok');
    } catch (err) {
      msg.className = 'inline-error';
      msg.textContent = err.message;
      msg.hidden = false;
    }
  });

  // ---------- Navigation ----------
  const nav = $('#main-nav');
  const navToggle = $('#nav-toggle');

  function setMobileMenu(open) {
    nav.classList.toggle('visible', open);
    navToggle.setAttribute('aria-expanded', String(open));
    navToggle.querySelector('use').setAttribute('href', open ? '#i-close' : '#i-menu');
  }

  navToggle.addEventListener('click', () => setMobileMenu(!nav.classList.contains('visible')));

  function switchTab(tab) {
    activeTab = tab;
    setMobileMenu(false);
    if (location.hash !== `#${tab}`) {
      history.replaceState(null, '', `#${tab}`);
    }

    all('#main-nav a').forEach((a) => a.classList.toggle('active', a.dataset.tab === tab));
    all('.tab-panel').forEach((sec) => (sec.hidden = sec.id !== `tab-${tab}`));

    clearInterval(overviewTimer);
    clearInterval(logsTimer);

    if (tab === 'overview') {
      loadOverview();
      overviewTimer = setInterval(loadOverview, 4000);
    } else if (tab === 'vpn') {
      vpn.loadStatus();
    } else if (tab === 'services') {
      loadServices();
    } else if (tab === 'logs') {
      loadLogs();
      logsTimer = setInterval(() => {
        if ($('#logs-auto').checked && activeTab === 'logs') loadLogs(true);
      }, 3000);
    } else if (tab === 'network') {
      loadNetwork();
    } else if (tab === 'terminal') {
      terminal.connect();
    }
  }

  all('#main-nav a[data-tab]').forEach((a) => {
    a.addEventListener('click', (e) => {
      e.preventDefault();
      switchTab(a.dataset.tab);
    });
  });

  $('#brand-home').addEventListener('click', (e) => {
    e.preventDefault();
    switchTab('overview');
  });

  all('[data-goto]').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.goto));
  });

  $('#quick-term-btn').addEventListener('click', () => quickShell.open());

  document.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.code === 'KeyK' && !$('#app-view').hidden) {
      e.preventDefault();
      quickShell.toggle();
    }
  });

  // ---------- TAB 1: OVERVIEW ----------
  async function loadOverview() {
    try {
      const [ov, svcRes, procRes, vpnRes] = await Promise.all([
        api.get('/api/system/overview'),
        api.get('/api/services'),
        api.get('/api/system/processes?limit=10'),
        api.get('/api/vpn/status').catch(() => null),
      ]);

      const h = ov.host || {};
      $('#ov-os').textContent = `${h.os || 'OpenWrt'} · ${h.arch || 'x86_64'} · ядро ${h.kernel || ''}`;
      $('#ov-hostname').textContent = h.hostname || 'OpenWrt';
      $('#ov-subtitle').textContent = `${h.cpu_model || ''} · аптайм ${fmtUptime(h.uptime)}`;

      // CPU Card
      const cpu = ov.cpu || {};
      $('#ov-cpu-val').textContent = `${(cpu.percent ?? 0).toFixed(1)}%`;
      const ld = (cpu.load || [0, 0, 0]).map((x) => Number(x).toFixed(2)).join(' · ');
      $('#ov-cpu-meta').textContent = `Load avg ${ld}`;

      const temps = ov.temperatures || [];
      const mainTemp = temps[0];
      const tempTag = $('#ov-temp');
      if (mainTemp) {
        tempTag.textContent = `${mainTemp.celsius}°C`;
        tempTag.className = `tag ${mainTemp.celsius >= 72 ? 'err' : mainTemp.celsius >= 60 ? 'warn' : 'ok'}`;
      }

      const hist = ov.history || [];
      $('#spark-cpu').innerHTML = sparkSvg(
        hist.map((p) => p.cpu),
        '#171718',
        'rgba(23,23,24,0.08)',
        100
      );

      $('#ov-cores').innerHTML = (cpu.cores || [])
        .map(
          (val, i) => `
          <div class="core-item tabular">
            <span>C${i} · ${Math.round(val)}%</span>
            <div class="bar-track"><div class="bar-fill ${val > 85 ? 'err' : val > 65 ? 'warn' : ''}" style="width:${val}%"></div></div>
          </div>`
        )
        .join('');

      // Memory Card
      const mem = ov.memory || {};
      $('#ov-mem-val').textContent = `${mem.percent ?? 0}%`;
      $('#ov-mem-meta').textContent = `${fmtBytes(mem.used)} / ${fmtBytes(mem.total)} (кэш ${fmtBytes(mem.cached)})`;
      $('#ov-swap-tag').textContent = `Swap ${mem.swap_percent ?? 0}%`;
      $('#ov-mem-bar').style.width = `${mem.percent ?? 0}%`;
      $('#spark-mem').innerHTML = sparkSvg(
        hist.map((p) => p.mem),
        '#171718',
        'rgba(23,23,24,0.08)',
        100
      );

      // Disks Card
      const disks = ov.disks || [];
      const storage = disks.find((d) => d.mount === '/mnt/storage') || disks[0];
      if (storage) {
        $('#ov-storage-tag').textContent = storage.mount;
        $('#ov-disk-val').textContent = `${storage.percent}%`;
        $('#ov-disk-meta').textContent = `Свободно ${fmtBytes(storage.available)} из ${fmtBytes(storage.total)}`;
      }
      $('#ov-disks').innerHTML = disks
        .slice(0, 3)
        .map(
          (d) => `
        <div class="disk-row tabular">
          <div class="row">
            <span class="mono">${esc(d.mount)}</span>
            <span class="muted">${fmtBytes(d.used)} / ${fmtBytes(d.total)}</span>
          </div>
          <div class="bar-track" style="margin-top:0">
            <div class="bar-fill ${d.percent > 90 ? 'err' : d.percent > 78 ? 'warn' : ''}" style="width:${d.percent}%"></div>
          </div>
        </div>`
        )
        .join('');

      // Dark Network & VPN Card
      const wan = (ov.interfaces || []).find((i) => i.role === 'WAN') || (ov.interfaces || [])[0];
      if (wan) {
        const totalBps = (wan.rx_bps || 0) + (wan.tx_bps || 0);
        $('#ov-wan-speed').textContent = fmtRate(totalBps);
        $('#ov-wan-meta').textContent = `↓ ${fmtRate(wan.rx_bps)} · ↑ ${fmtRate(wan.tx_bps)}`;
      }
      $('#spark-net').innerHTML = sparkSvg(
        hist.map((p) => (p.rx_bps || 0) + (p.tx_bps || 0)),
        '#ffffff',
        'rgba(255,255,255,0.14)'
      );

      if (vpnRes && vpnRes.online) {
        $('#ov-vpn-mode').textContent = (vpnRes.mode || 'rule').toUpperCase();
        const mainGroup = (vpnRes.groups || []).find((g) => !g.hidden);
        $('#ov-vpn-active').textContent = mainGroup
          ? `VPN: ${mainGroup.now || mainGroup.name}`
          : `Mihomo ${vpnRes.version}`;
      } else {
        $('#ov-vpn-active').textContent = 'Mihomo не отвечает';
      }

      // Active Tunnels List
      const tunnels = ov.tunnels || [];
      $('#ov-tunnels').innerHTML = tunnels
        .map(
          (t) => `
        <div class="list-row">
          <div>
            <b>${esc(t.title)}</b>
            <div class="muted small">Порт :${t.local_port}${t.public_domain ? ` · ${esc(t.public_domain.replace('https://', ''))}` : ''}</div>
          </div>
          <div class="mono small truncate">
            ${
              t.url
                ? `<a class="textlink mono small" href="${esc(t.url)}" target="_blank" rel="noopener">${esc(t.url)} <svg class="arrow"><use href="#i-out" /></svg></a>`
                : '<span class="muted">Туннель не запущен</span>'
            }
          </div>
          <div class="svc-actions">
            ${
              t.url
                ? `<button type="button" class="pill ghost xs" data-copy-url="${esc(t.url)}">Копировать</button>`
                : ''
            }
            <button type="button" class="pill ghost xs" data-restart-svc="${esc(t.service)}">Рестарт</button>
          </div>
        </div>`
        )
        .join('');

      all('[data-copy-url]').forEach((b) => {
        b.onclick = async () => {
          await navigator.clipboard.writeText(b.dataset.copyUrl).catch(() => {});
          toast('Ссылка скопирована', 'ok');
        };
      });
      all('[data-restart-svc]').forEach((b) => {
        b.onclick = () => triggerServiceAction(b.dataset.restartSvc, 'restart');
      });

      // Key Services Quick Strip
      const keyNames = ['mihomo', 'ghostlog', 'stasuck', 'stasuck-llm', 'filebrowser', 'gvsrv-tunnel'];
      const keySvcs = (svcRes.services || []).filter((s) => keyNames.includes(s.name));
      $('#ov-services-quick').innerHTML = keySvcs
        .map(
          (s) => `
        <div class="proc-row" style="grid-template-columns:1fr auto auto">
          <div class="svc-name-cell">
            <span class="dot ${s.running ? 'ok' : 'err'}"></span>
            <div>
              <strong>${esc(s.title)}</strong>
              <span class="muted small" style="margin-left:6px">${s.rss_bytes ? fmtBytes(s.rss_bytes) : ''}</span>
            </div>
          </div>
          <span class="tag ${s.running ? 'ok' : 'err'}">${s.running ? 'Работает' : 'Остановлен'}</span>
          <button type="button" class="pill ghost xs" data-quick-restart="${esc(s.name)}">Рестарт</button>
        </div>`
        )
        .join('');

      all('[data-quick-restart]').forEach((b) => {
        b.onclick = () => triggerServiceAction(b.dataset.quickRestart, 'restart');
      });

      // Processes
      const procs = procRes.processes || [];
      $('#ov-proc-count').textContent = `Топ ${procs.length} по RAM`;
      $('#ov-processes').innerHTML = procs
        .map(
          (p) => `
        <div class="proc-row tabular">
          <span class="mono muted">${p.pid}</span>
          <span class="mono truncate" title="${esc(p.cmd)}">${esc(p.name)} <span class="muted">${esc(p.user)}</span></span>
          <strong>${fmtBytes(p.rss_bytes)}</strong>
        </div>`
        )
        .join('');
    } catch (err) {
      toast(err.message, 'err');
    }
  }

  $('#btn-refresh-overview').addEventListener('click', () => loadOverview());

  $('#btn-rotate-tunnel').addEventListener('click', async () => {
    const ok = await confirmAction(
      'Перевыпустить Cloudflare туннель?',
      'Будет создана новая ссылка trycloudflare.com и автоматически записана в GitHub Gist. Панель переподключится сама за ~10 секунд.'
    );
    if (!ok) return;
    try {
      await api.post('/api/tunnel/rotate', {});
      toast('Перезапускаем туннель... переподключимся автоматически', 'ok');
      setTimeout(() => api.resolveEndpoint(true), 8000);
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  $('#btn-reboot').addEventListener('click', async () => {
    const ok = await confirmAction(
      'Перезагрузить OpenWrt сервер?',
      'Интернет, VPN и все боты пропадут примерно на 45–60 секунд. После запуска туннель поднимется сам.',
      true
    );
    if (!ok) return;
    try {
      const res = await api.post('/api/system/reboot', { confirm: true });
      toast(res.message, 'ok');
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  // ---------- TAB 3: SERVICES ----------
  async function loadServices() {
    try {
      const includeAll = $('#svc-show-all').checked;
      const res = await api.get(`/api/services?all=${includeAll ? 'true' : 'false'}`);
      lastServicesCache = res.services || [];
      renderServices();
    } catch (err) {
      toast(err.message, 'err');
    }
  }

  function renderServices() {
    const q = $('#svc-search').value.trim().toLowerCase();
    const list = lastServicesCache.filter(
      (s) => !q || s.name.toLowerCase().includes(q) || s.title.toLowerCase().includes(q) || s.desc.toLowerCase().includes(q)
    );

    const groups = [
      { key: 'apps', title: 'Приложения и боты' },
      { key: 'vpn', title: 'VPN и прокси' },
      { key: 'network', title: 'Сеть' },
      { key: 'system', title: 'Система OpenWrt' },
    ];

    const container = $('#services-container');
    container.innerHTML = groups
      .map((g) => {
        const items = list.filter((s) => s.category === g.key);
        if (!items.length) return '';
        return `
          <div class="svc-group">
            <div class="svc-group-title">${g.title}</div>
            <div class="list-card">
              ${items
                .map(
                  (s) => `
                <div class="svc-row">
                  <div class="svc-name-cell">
                    <span class="dot ${s.running ? 'ok' : 'err'}"></span>
                    <div>
                      <b>${esc(s.title)}</b>
                      <div class="muted small mono">${esc(s.name)}${s.port ? ` · :${s.port}` : ''}</div>
                    </div>
                  </div>
                  <div>
                    <div class="small">${esc(s.desc)}</div>
                    <div class="muted small tabular" style="margin-top:3px">
                      ${s.running ? `PID ${s.pids.join(', ') || '—'}${s.rss_bytes ? ` · ${fmtBytes(s.rss_bytes)}` : ''}` : 'Не запущен'}
                      · Автозапуск: ${s.enabled ? 'вкл' : 'выкл'}
                    </div>
                  </div>
                  <div class="svc-actions">
                    <button type="button" class="pill ghost xs" data-svc="${esc(s.name)}" data-act="restart">Рестарт</button>
                    ${
                      s.running
                        ? `<button type="button" class="pill ghost xs danger-text" data-svc="${esc(s.name)}" data-act="stop">Стоп</button>`
                        : `<button type="button" class="pill xs" data-svc="${esc(s.name)}" data-act="start">Старт</button>`
                    }
                    <button type="button" class="pill ghost xs" data-svc="${esc(s.name)}" data-act="${s.enabled ? 'disable' : 'enable'}">
                      ${s.enabled ? 'Выкл авто' : 'Вкл авто'}
                    </button>
                  </div>
                </div>`
                )
                .join('')}
            </div>
          </div>`;
      })
      .join('');

    container.querySelectorAll('[data-svc]').forEach((btn) => {
      btn.addEventListener('click', () => triggerServiceAction(btn.dataset.svc, btn.dataset.act));
    });
  }

  async function triggerServiceAction(name, action) {
    const danger = ['stop', 'disable'].includes(action) || ['gvsrv', 'gvsrv-tunnel', 'network', 'dropbear'].includes(name);
    if (danger) {
      const ok = await confirmAction(
        `${action.toUpperCase()} сервис ${name}?`,
        name === 'gvsrv-tunnel'
          ? 'Туннель пересоздаст ссылку в Gist, панель автоматически переподключится.'
          : name === 'network'
            ? 'Перезапуск сети временно разорвёт соединение с роутером.'
            : `Выполнить /etc/init.d/${name} ${action}?`,
        action === 'stop'
      );
      if (!ok) return;
    }
    try {
      const res = await api.post(`/api/services/${encodeURIComponent(name)}/${encodeURIComponent(action)}`, {});
      toast(`${name}: ${res.output || action}`, res.ok ? 'ok' : 'err');
      if (name === 'gvsrv-tunnel') {
        setTimeout(() => api.resolveEndpoint(true), 8000);
      } else {
        setTimeout(() => {
          if (activeTab === 'services') loadServices();
          if (activeTab === 'overview') loadOverview();
        }, 900);
      }
    } catch (err) {
      toast(err.message, 'err');
    }
  }

  $('#svc-search').addEventListener('input', renderServices);
  $('#svc-show-all').addEventListener('change', loadServices);
  $('#svc-refresh-btn').addEventListener('click', loadServices);

  // ---------- TAB 4: LOGS ----------
  async function loadLogs(silent = false) {
    const outEl = $('#logs-output');
    try {
      const limit = $('#logs-limit').value;
      const q = $('#logs-query').value.trim();
      const res = await api.get(
        `/api/logs?source=${encodeURIComponent(currentLogSource)}&limit=${limit}&q=${encodeURIComponent(q)}`
      );
      $('#logs-bar-title').textContent = res.title;
      $('#logs-bar-count').textContent = `${res.count} строк`;

      const atBottom = outEl.scrollHeight - outEl.scrollTop - outEl.clientHeight < 60;
      const lines = res.lines || [];
      if (!lines.length) {
        outEl.textContent = 'Совпадений в журнале не найдено.';
        return;
      }
      outEl.innerHTML = lines
        .map((line) => {
          const low = line.toLowerCase();
          const cls =
            low.includes('error') || low.includes('err ') || low.includes('fail') || low.includes('crit')
              ? 'err'
              : low.includes('warn')
                ? 'warn'
                : low.includes('synced') || low.includes('succeeded') || low.includes('assigned')
                  ? 'ok'
                  : '';
          return `<span class="log-line ${cls}">${esc(line)}</span>`;
        })
        .join('');
      if (atBottom || !silent) {
        outEl.scrollTop = outEl.scrollHeight;
      }
    } catch (err) {
      if (!silent) toast(err.message, 'err');
    }
  }

  all('#logs-source-seg button').forEach((btn) => {
    btn.addEventListener('click', () => {
      currentLogSource = btn.dataset.src;
      all('#logs-source-seg button').forEach((b) => b.setAttribute('aria-pressed', String(b === btn)));
      loadLogs();
    });
  });
  $('#logs-query').addEventListener('input', () => loadLogs());
  $('#logs-limit').addEventListener('change', () => loadLogs());
  $('#logs-refresh-btn').addEventListener('click', () => loadLogs());
  $('#logs-copy-btn').addEventListener('click', async () => {
    await navigator.clipboard.writeText($('#logs-output').textContent).catch(() => {});
    toast('Лог скопирован', 'ok');
  });

  // ---------- TAB 5: NETWORK ----------
  async function loadNetwork() {
    try {
      const [ov, cl] = await Promise.all([
        api.get('/api/system/overview'),
        api.get('/api/system/clients'),
      ]);

      $('#net-ifaces').innerHTML = (ov.interfaces || [])
        .map(
          (i) => `
        <article class="card iface-card">
          <div class="metric-top">
            <div>
              <b class="mono">${esc(i.name)}</b>
              <span class="tag" style="margin-left:6px">${esc(i.role)}</span>
            </div>
            <span class="tag ${i.state === 'UP' ? 'ok' : ''}">${esc(i.state)}</span>
          </div>
          <div class="mono small" style="margin-top:12px">${(i.ipv4 || []).map(esc).join(', ') || 'Нет IPv4'}</div>
          <div class="metric-meta tabular" style="margin-top:10px">
            ↓ ${fmtRate(i.rx_bps)} (${fmtBytes(i.rx_bytes)})<br />
            ↑ ${fmtRate(i.tx_bps)} (${fmtBytes(i.tx_bytes)})
          </div>
        </article>`
        )
        .join('');

      const clients = cl.clients || [];
      $('#net-clients-count').textContent = `${clients.length} устройств`;
      $('#net-clients').innerHTML = clients.length
        ? clients
            .map((c) => {
              const online = ['REACHABLE', 'DELAY', 'PROBE'].includes(c.state);
              return `
            <div class="proc-row" style="grid-template-columns:1fr auto auto">
              <div class="svc-name-cell">
                <span class="dot ${online ? 'ok' : ''}"></span>
                <div>
                  <b>${esc(c.hostname || c.ip)}</b>
                  <div class="muted small mono">${esc(c.ip)}${c.mac ? ` · ${esc(c.mac)}` : ''}</div>
                </div>
              </div>
              <span class="tag ${online ? 'ok' : ''}">${online ? 'Онлайн' : esc(c.state)}</span>
              <span class="muted small mono">${esc(c.interface)}</span>
            </div>`;
            })
            .join('')
        : '<p class="muted small" style="padding:14px 0">Активных устройств не найдено.</p>';
    } catch (err) {
      toast(err.message, 'err');
    }
  }

  $('#net-refresh-btn').addEventListener('click', loadNetwork);
  $('#net-restart-btn').addEventListener('click', () => triggerServiceAction('network', 'restart'));

  $('#ping-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const host = $('#ping-host').value.trim();
    const out = $('#ping-output');
    out.textContent = `ping -c 4 ${host} ...`;
    try {
      const res = await api.post('/api/system/ping', { host });
      out.textContent = res.output || '(пусто)';
    } catch (err) {
      out.textContent = `Ошибка: ${err.message}`;
    }
  });

  // ---------- Bootstrap ----------
  async function boot() {
    await api.resolveEndpoint(false);
    if (api.baseUrl) {
      try {
        // Checks either localStorage Bearer token OR shared HttpOnly gv_sso cookie (Domain=.detron.ru)
        const me = await api.request('/api/auth/me', { method: 'GET', noAuth: !api.token });
        if (me && me.username) {
          api.setUsername(me.username);
          await showApp();
          return;
        }
      } catch {
        // not logged in yet -> show login screen
      }
    }
    await showAuth();
  }

  boot();
})();
