(() => {
  const GIST_ID = '0357b215ed4fa6a8a0106e2df5ef3e43';
  const GIST_OWNER = 'GLEBBOFRI';
  const GIST_FILE = 'gvsrv-endpoint.json';

  const LS_TOKEN = 'gvsrv_token';
  const LS_USER = 'gvsrv_user';
  const LS_CACHED_URL = 'gvsrv_cached_url';
  const LS_CUSTOM_URL = 'gvsrv_custom_url';

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} Б`;
    const units = ['КБ', 'МБ', 'ГБ', 'ТБ'];
    let v = n / 1024;
    let i = 0;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return `${v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)} ${units[i]}`;
  }

  function fmtRate(bps) {
    const bits = (Number(bps) || 0) * 8;
    if (bits < 1000) return `${bits.toFixed(0)} bps`;
    if (bits < 1e6) return `${(bits / 1e3).toFixed(0)} Kbps`;
    if (bits < 1e9) return `${(bits / 1e6).toFixed(1)} Mbps`;
    return `${(bits / 1e9).toFixed(2)} Gbps`;
  }

  function fmtUptime(sec) {
    const s = Math.max(0, Math.floor(Number(sec) || 0));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    const parts = [];
    if (d) parts.push(`${d}д`);
    if (h || d) parts.push(`${h}ч`);
    parts.push(`${m}м`);
    return parts.join(' ');
  }

  function fmtDateTime(epochSec) {
    if (!epochSec) return '—';
    return new Date(epochSec * 1000).toLocaleString('ru-RU', {
      day: '2-digit',
      month: '2-digit',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  }

  function toast(message, kind = '') {
    const root = document.getElementById('toast-root');
    if (!root) return;
    const el = document.createElement('div');
    el.className = `toast ${kind}`.trim();
    el.textContent = message;
    root.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transform = 'translateY(8px)';
      el.style.transition = 'opacity .2s, transform .2s';
      setTimeout(() => el.remove(), 220);
    }, 3400);
  }

  async function probeHealth(baseUrl, timeoutMs = 4500) {
    const clean = (baseUrl || '').trim().replace(/\/+$/, '');
    if (!clean) return { ok: false, ms: 0 };
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    const t0 = performance.now();
    try {
      const resp = await fetch(`${clean}/api/health`, {
        method: 'GET',
        cache: 'no-store',
        signal: ctrl.signal,
      });
      if (!resp.ok) return { ok: false, ms: 0 };
      const data = await resp.json();
      return {
        ok: Boolean(data && data.ok && data.service === 'gvsrv'),
        ms: Math.round(performance.now() - t0),
      };
    } catch {
      return { ok: false, ms: 0 };
    } finally {
      clearTimeout(timer);
    }
  }

  async function fetchGistEndpoint() {
    // 1. Try GitHub Gist API first (instant update, no CDN lag)
    try {
      const r = await fetch(`https://api.github.com/gists/${GIST_ID}?_=${Date.now()}`, {
        cache: 'no-store',
        headers: { Accept: 'application/vnd.github+json' },
      });
      if (r.ok) {
        const data = await r.json();
        const fileObj = data.files && data.files[GIST_FILE];
        if (fileObj && fileObj.content) {
          const parsed = JSON.parse(fileObj.content);
          if (parsed.url && parsed.url.startsWith('https://')) {
            return {
              url: parsed.url.replace(/\/+$/, ''),
              updatedAt: parsed.updated_at || '',
            };
          }
        }
      }
    } catch {
      // fall through to raw gist
    }

    // 2. Fallback to raw gist URL (no 60/hr API rate limit)
    try {
      const r = await fetch(
        `https://gist.githubusercontent.com/${GIST_OWNER}/${GIST_ID}/raw/${GIST_FILE}?t=${Date.now()}`,
        { cache: 'no-store' }
      );
      if (r.ok) {
        const parsed = await r.json();
        if (parsed.url && parsed.url.startsWith('https://')) {
          return {
            url: parsed.url.replace(/\/+$/, ''),
            updatedAt: parsed.updated_at || '',
          };
        }
      }
    } catch {
      // ignore
    }
    return null;
  }

  const NAMED_API_URL = 'https://gvsrv-api.detron.ru';

  function isSelfHostedOrigin() {
    const h = window.location.hostname;
    return (
      h === '192.168.1.1' ||
      h === '127.0.0.1' ||
      h === 'localhost' ||
      h.endsWith('.trycloudflare.com') ||
      h === 'gvsrv-api.detron.ru'
    );
  }

  function isDetronOrigin() {
    const h = window.location.hostname;
    return h === 'detron.ru' || h.endsWith('.detron.ru');
  }

  class ApiClient {
    constructor() {
      this.baseUrl = '';
      this.latencyMs = 0;
      this.state = 'checking'; // checking | online | reconnecting | offline
      this._resolving = null;
      this._onStateChange = [];
      this._onUnauthorized = null;
    }

    get token() {
      return localStorage.getItem(LS_TOKEN) || sessionStorage.getItem(LS_TOKEN) || '';
    }

    setToken(token, remember = true) {
      localStorage.removeItem(LS_TOKEN);
      sessionStorage.removeItem(LS_TOKEN);
      if (token) {
        (remember ? localStorage : sessionStorage).setItem(LS_TOKEN, token);
      }
    }

    get username() {
      return localStorage.getItem(LS_USER) || 'gleb';
    }

    setUsername(user) {
      if (user) localStorage.setItem(LS_USER, user);
    }

    get customUrl() {
      return (localStorage.getItem(LS_CUSTOM_URL) || '').trim().replace(/\/+$/, '');
    }

    setCustomUrl(url) {
      const clean = (url || '').trim().replace(/\/+$/, '');
      if (clean) localStorage.setItem(LS_CUSTOM_URL, clean);
      else localStorage.removeItem(LS_CUSTOM_URL);
      this.baseUrl = '';
    }

    onState(fn) {
      this._onStateChange.push(fn);
    }

    _emitState(state, detail = '') {
      this.state = state;
      this._onStateChange.forEach((fn) => fn(state, detail, this.baseUrl, this.latencyMs));
    }

    async resolveEndpoint(forceGist = false) {
      if (this._resolving) return this._resolving;
      this._resolving = (async () => {
        this._emitState(this.baseUrl ? 'reconnecting' : 'checking', 'Подключение к серверу...');

        // 1. Custom override
        if (this.customUrl) {
          const res = await probeHealth(this.customUrl, 5000);
          if (res.ok) {
            this.baseUrl = this.customUrl;
            this.latencyMs = res.ms;
            this._emitState('online', `Подключено (${res.ms} мс)`);
            return this.baseUrl;
          }
          this._emitState('offline', `Нет ответа от ${this.customUrl}`);
          return '';
        }

        // 2. Direct self-hosted origin (LAN 192.168.1.1:8095 / localhost / direct tunnel)
        if (!forceGist && isSelfHostedOrigin()) {
          const res = await probeHealth(window.location.origin, 2500);
          if (res.ok) {
            this.baseUrl = window.location.origin;
            this.latencyMs = res.ms;
            this._emitState('online', `Локально · ${res.ms} мс`);
            return this.baseUrl;
          }
        }

        // 3. Fast permanent Named Cloudflare Tunnel (zero Gist delay, enables Domain=.detron.ru SSO!)
        if (isDetronOrigin() || !forceGist) {
          const res = await probeHealth(NAMED_API_URL, 3500);
          if (res.ok) {
            this.baseUrl = NAMED_API_URL;
            this.latencyMs = res.ms;
            localStorage.setItem(LS_CACHED_URL, NAMED_API_URL);
            this._emitState('online', `Туннель активен · ${res.ms} мс`);
            return this.baseUrl;
          }
        }

        // 4. Cached fallback URL (if still running Quick Tunnel)
        const cached = (localStorage.getItem(LS_CACHED_URL) || '').trim();
        if (!forceGist && cached && cached !== NAMED_API_URL) {
          const res = await probeHealth(cached, 3500);
          if (res.ok) {
            this.baseUrl = cached;
            this.latencyMs = res.ms;
            this._emitState('online', `Туннель активен · ${res.ms} мс`);
            return this.baseUrl;
          }
        }

        // 5. Fallback Gist lookup
        const gistInfo = await fetchGistEndpoint();
        if (gistInfo && gistInfo.url) {
          const res = await probeHealth(gistInfo.url, 6000);
          if (res.ok) {
            this.baseUrl = gistInfo.url;
            this.latencyMs = res.ms;
            localStorage.setItem(LS_CACHED_URL, gistInfo.url);
            this._emitState('online', `Туннель активен · ${res.ms} мс`);
            return this.baseUrl;
          }
          this._emitState('offline', 'Туннель временно не отвечает — переподключается...');
          return '';
        }

        this._emitState('offline', 'Не удалось подключиться к серверу.');
        return '';
      })();

      try {
        return await this._resolving;
      } finally {
        this._resolving = null;
      }
    }

    async request(path, options = {}) {
      if (!this.baseUrl) {
        await this.resolveEndpoint(false);
      }
      if (!this.baseUrl) {
        throw new Error('Сервер недоступен: активный туннель не найден.');
      }

      const doFetch = async () => {
        const headers = new Headers(options.headers || {});
        headers.set('X-GV-Auth', '1');
        if (this.token && !options.noAuth) {
          headers.set('Authorization', `Bearer ${this.token}`);
        }
        if (options.json !== undefined) {
          headers.set('Content-Type', 'application/json');
        }
        const resp = await fetch(`${this.baseUrl}${path}`, {
          method: options.method || 'GET',
          headers,
          credentials: 'include',
          body:
            options.json !== undefined
              ? JSON.stringify(options.json)
              : options.body,
          cache: 'no-store',
        });
        return resp;
      };

      let resp;
      try {
        resp = await doFetch();
        // Cloudflare Quick Tunnel returns 530 / 502 when an old tunnel link just died
        if ([502, 503, 521, 522, 524, 530].includes(resp.status) && !options._retried) {
          throw new TypeError(`Tunnel HTTP ${resp.status}`);
        }
      } catch (err) {
        if (!options._retried && !this.customUrl) {
          const newBase = await this.resolveEndpoint(true);
          if (newBase) {
            return this.request(path, { ...options, _retried: true });
          }
        }
        this._emitState('offline', 'Потеряна связь с туннелем');
        throw new Error('Потеряна связь с сервером. Попробуйте обновить подключение.');
      }

      if (this.state !== 'online') {
        this._emitState('online', 'Онлайн');
      }

      if (resp.status === 401 && !options.noAuth) {
        this.setToken('');
        if (this._onUnauthorized) this._onUnauthorized();
        throw new Error('Сессия истекла. Войдите снова.');
      }

      if (options.rawText) {
        const txt = await resp.text();
        if (!resp.ok) throw new Error(txt || `Ошибка ${resp.status}`);
        return txt;
      }

      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        throw new Error(data.detail || data.message || `Ошибка HTTP ${resp.status}`);
      }
      return data;
    }

    get(path) {
      return this.request(path, { method: 'GET' });
    }

    post(path, json, extra = {}) {
      return this.request(path, { method: 'POST', json, ...extra });
    }

    put(path, json) {
      return this.request(path, { method: 'PUT', json });
    }

    del(path) {
      return this.request(path, { method: 'DELETE' });
    }

    wsUrl(path) {
      return this.baseUrl.replace(/^http/i, 'ws') + path;
    }
  }

  window.GV = {
    api: new ApiClient(),
    esc,
    fmtBytes,
    fmtRate,
    fmtUptime,
    fmtDateTime,
    toast,
    GIST_ID,
  };
})();
