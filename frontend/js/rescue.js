(() => {
  const { api, esc, toast } = window.GV;

  const LS_GIST = 'gvsrv_rescue_gist_id';
  const LS_GH_TOKEN = 'gvsrv_rescue_gh_token';
  const RESCUE_CMD_FILE = 'rescue_command.json';
  const RESCUE_STATUS_FILE = 'rescue_status.json';
  const ITERATIONS = 150000;

  function toBase64(bytes) {
    let bin = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  function concatBytes(...arrays) {
    const total = arrays.reduce((sum, a) => sum + a.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const a of arrays) {
      out.set(a, offset);
      offset += a.length;
    }
    return out;
  }

  function randomHex(nBytes) {
    const buf = new Uint8Array(nBytes);
    crypto.getRandomValues(buf);
    return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  async function encryptEnvelope(payloadObj, passphrase) {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error('Web Crypto API недоступен — открой панель по HTTPS.');
    }
    if (!passphrase || passphrase.length < 4) {
      throw new Error('Введи Rescue-пароль.');
    }
    const enc = new TextEncoder();
    const requestId = payloadObj.request_id || randomHex(12);
    const payload = {
      ...payloadObj,
      request_id: requestId,
      ts: Math.floor(Date.now() / 1000),
    };

    const salt = new Uint8Array(16);
    const nonce = new Uint8Array(16);
    crypto.getRandomValues(salt);
    crypto.getRandomValues(nonce);

    const baseKey = await crypto.subtle.importKey(
      'raw',
      enc.encode(passphrase),
      { name: 'PBKDF2' },
      false,
      ['deriveBits']
    );
    const masterBits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
      baseKey,
      512
    );
    const master = new Uint8Array(masterBits);
    const encKey = await crypto.subtle.importKey(
      'raw',
      master.subarray(0, 32),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    const macKey = await crypto.subtle.importKey(
      'raw',
      master.subarray(32, 64),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );

    const plaintext = enc.encode(JSON.stringify(payload));
    const ct = new Uint8Array(plaintext.length);
    const blocks = Math.ceil(plaintext.length / 32);
    const batchSize = 32;

    for (let start = 0; start < blocks; start += batchSize) {
      const end = Math.min(blocks, start + batchSize);
      const jobs = [];
      for (let c = start; c < end; c++) {
        const inp = new Uint8Array(20);
        inp.set(nonce, 0);
        inp[16] = (c >>> 24) & 0xff;
        inp[17] = (c >>> 16) & 0xff;
        inp[18] = (c >>> 8) & 0xff;
        inp[19] = c & 0xff;
        jobs.push(crypto.subtle.sign('HMAC', encKey, inp));
      }
      const outs = await Promise.all(jobs);
      for (let j = 0; j < outs.length; j++) {
        const ks = new Uint8Array(outs[j]);
        const off = (start + j) * 32;
        const take = Math.min(32, plaintext.length - off);
        for (let k = 0; k < take; k++) {
          ct[off + k] = plaintext[off + k] ^ ks[k];
        }
      }
    }

    const macInput = concatBytes(enc.encode('gv-rescue-v1|'), salt, nonce, ct);
    const tagBuf = await crypto.subtle.sign('HMAC', macKey, macInput);
    const tag = new Uint8Array(tagBuf);

    return {
      v: 1,
      alg: 'gv-etm-sha256-v1',
      request_id: requestId,
      iterations: ITERATIONS,
      salt: toBase64(salt),
      nonce: toBase64(nonce),
      ct: toBase64(ct),
      tag: toBase64(tag),
    };
  }

  class RescueManager {
    constructor() {
      this.pollTimer = null;
      this.activeRequestId = '';
      this.gistId = localStorage.getItem(LS_GIST) || '';
      this.ghToken = localStorage.getItem(LS_GH_TOKEN) || '';
      this._bindUI();
    }

    syncGistIdFromServer(gistId) {
      if (gistId && typeof gistId === 'string') {
        this.gistId = gistId.trim();
        localStorage.setItem(LS_GIST, this.gistId);
        const inp = document.getElementById('rescue-gist-id');
        if (inp && !inp.value) inp.value = this.gistId;
      }
    }

    _bindUI() {
      const dlg = document.getElementById('rescue-dialog');
      if (!dlg) return;

      const openBtns = document.querySelectorAll('[data-open-rescue]');
      openBtns.forEach((btn) => {
        btn.addEventListener('click', () => this.open());
      });

      dlg.addEventListener('close', () => this.stopPolling());

      const fileBtn = document.getElementById('rescue-file-btn');
      const fileInp = document.getElementById('rescue-file-input');
      if (fileBtn && fileInp) {
        fileBtn.addEventListener('click', () => fileInp.click());
        fileInp.addEventListener('change', async () => {
          const f = fileInp.files && fileInp.files[0];
          if (!f) return;
          if (f.size > 1500 * 1024) {
            toast('Файл больше 1.5 МБ — вставь только нужный YAML', 'err');
            return;
          }
          const txt = await f.text();
          document.getElementById('rescue-content').value = txt;
          toast(`Загружен файл ${f.name}`, 'ok');
        });
      }

      document.getElementById('rescue-save-creds')?.addEventListener('click', () => {
        const gid = document.getElementById('rescue-gist-id').value.trim();
        const tok = document.getElementById('rescue-gh-token').value.trim();
        if (gid) {
          this.gistId = gid;
          localStorage.setItem(LS_GIST, gid);
        }
        if (tok) {
          this.ghToken = tok;
          localStorage.setItem(LS_GH_TOKEN, tok);
        }
        toast('Параметры аварийного канала сохранены в этом браузере', 'ok');
        this.refreshStatus();
      });

      document.getElementById('rescue-refresh-btn')?.addEventListener('click', () => {
        this.refreshStatus();
      });

      document.getElementById('rescue-send-btn')?.addEventListener('click', () => {
        this.sendAction('apply_vpn');
      });

      document.getElementById('rescue-restart-mihomo-btn')?.addEventListener('click', () => {
        this.sendAction('restart_mihomo');
      });
    }

    open() {
      const dlg = document.getElementById('rescue-dialog');
      if (!dlg) return;
      document.getElementById('rescue-gist-id').value = this.gistId;
      document.getElementById('rescue-gh-token').value = this.ghToken;
      const details = document.getElementById('rescue-setup-details');
      if (details) {
        details.open = !(this.gistId && this.ghToken);
      }
      dlg.showModal();
      if (this.gistId && this.ghToken) {
        this.refreshStatus();
      }
    }

    stopPolling() {
      if (this.pollTimer) {
        clearInterval(this.pollTimer);
        this.pollTimer = null;
      }
    }

    _setStatusBox(state, title, detail = '') {
      const box = document.getElementById('rescue-status-box');
      if (!box) return;
      box.hidden = false;
      box.className = `rescue-status ${state}`;
      box.innerHTML = `
        <div class="rescue-status-title">${esc(title)}</div>
        ${detail ? `<div class="rescue-status-detail">${esc(detail)}</div>` : ''}
      `;
    }

    async _gistFetch(method, bodyObj = null) {
      const gid = (document.getElementById('rescue-gist-id')?.value || this.gistId).trim();
      const tok = (document.getElementById('rescue-gh-token')?.value || this.ghToken).trim();
      if (!gid || !tok) {
        throw new Error('Укажи Rescue Gist ID и GitHub Token (scope: gist) в блоке настройки.');
      }
      this.gistId = gid;
      this.ghToken = tok;
      localStorage.setItem(LS_GIST, gid);
      localStorage.setItem(LS_GH_TOKEN, tok);

      const url = `https://api.github.com/gists/${encodeURIComponent(gid)}${
        method === 'GET' ? `?_=${Date.now()}` : ''
      }`;
      const resp = await fetch(url, {
        method,
        cache: 'no-store',
        headers: {
          Authorization: `Bearer ${tok}`,
          Accept: 'application/vnd.github+json',
          ...(bodyObj ? { 'Content-Type': 'application/json' } : {}),
        },
        body: bodyObj ? JSON.stringify(bodyObj) : undefined,
      });
      if (!resp.ok) {
        let msg = `GitHub API HTTP ${resp.status}`;
        try {
          const j = await resp.json();
          if (j && j.message) msg += `: ${j.message}`;
        } catch {}
        throw new Error(msg);
      }
      return resp.json();
    }

    async refreshStatus() {
      try {
        const gist = await this._gistFetch('GET');
        const stFile = gist.files && gist.files[RESCUE_STATUS_FILE];
        const cmdFile = gist.files && gist.files[RESCUE_CMD_FILE];
        let pendingId = '';
        if (cmdFile && cmdFile.content) {
          try {
            pendingId = JSON.parse(cmdFile.content).request_id || '';
          } catch {}
        }
        if (!stFile || !stFile.content) {
          this._setStatusBox(
            'idle',
            pendingId ? 'Команда ждёт роутер в Gist...' : 'Аварийный канал подключён',
            pendingId ? `request_id: ${pendingId}` : 'Предыдущих команд пока нет.'
          );
          return null;
        }
        const st = JSON.parse(stFile.content);
        const tsStr = st.updated_at ? new Date(st.updated_at).toLocaleString('ru-RU') : '';
        if (pendingId && (!this.activeRequestId || pendingId === this.activeRequestId) && st.request_id !== pendingId) {
          this._setStatusBox(
            'pending',
            'Зашифрованная команда отправлена — ждём роутер (до 30–60 сек)...',
            `request_id: ${pendingId}`
          );
          return st;
        }
        const cls =
          st.state === 'ok' || st.state === 'ready'
            ? 'ok'
            : st.state === 'error'
            ? 'err'
            : 'pending';
        const title =
          st.state === 'ok'
            ? '✓ Роутер выполнил команду'
            : st.state === 'ready'
            ? '✓ Аварийный канал готов'
            : st.state === 'error'
            ? '✕ Ошибка на роутере'
            : st.state === 'applying'
            ? '⏳ Роутер применяет конфиг...'
            : 'Аварийный канал готов';
        const detail = [st.message || '', tsStr ? `Обновлено: ${tsStr}` : ''].filter(Boolean).join(' · ');
        this._setStatusBox(cls, title, detail);

        if (this.activeRequestId && st.request_id === this.activeRequestId && (st.state === 'ok' || st.state === 'error')) {
          this.stopPolling();
          if (st.state === 'ok') {
            toast('Роутер применил аварийный конфиг!', 'ok');
            if (st.tunnel_ready) {
              setTimeout(() => api.resolveEndpoint(true), 1200);
            }
          }
        }
        return st;
      } catch (err) {
        this._setStatusBox('err', 'Не удалось прочитать Rescue Gist', err.message);
        return null;
      }
    }

    async sendAction(action) {
      const btn = document.getElementById('rescue-send-btn');
      const pass = document.getElementById('rescue-password').value;
      const content = document.getElementById('rescue-content').value.trim();
      const url = document.getElementById('rescue-url').value.trim();
      const mode = document.getElementById('rescue-mode').value || 'smart_merge';

      if (action === 'apply_vpn' && !content && !url) {
        toast('Вставь YAML-конфиг, ссылки vless:// или URL подписки', 'err');
        return;
      }
      if (!pass) {
        toast('Введи Rescue-пароль для шифрования команды', 'err');
        return;
      }

      if (btn) btn.disabled = true;
      try {
        this._setStatusBox('pending', 'Шифруем пакет и отправляем в приватный Gist...');
        const payload =
          action === 'apply_vpn'
            ? { action: 'apply_vpn', mode, content, url }
            : { action };
        const envelope = await encryptEnvelope(payload, pass);
        this.activeRequestId = envelope.request_id;

        await this._gistFetch('PATCH', {
          files: {
            [RESCUE_CMD_FILE]: {
              content: JSON.stringify(envelope, null, 2),
            },
          },
        });

        this._setStatusBox(
          'pending',
          'Отправлено в приватный Gist! Ждём, пока роутер заберёт команду...',
          `Когда VPN лежит, роутер проверяет Gist каждые 25 сек напрямую (DIRECT). Когда VPN жив — каждые 5 мин.`
        );
        toast('Зашифрованная команда отправлена в Rescue Gist', 'ok');

        this.stopPolling();
        let ticks = 0;
        this.pollTimer = setInterval(() => {
          ticks += 1;
          if (ticks > 75) {
            this.stopPolling();
            return;
          }
          this.refreshStatus();
        }, 5000);
      } catch (err) {
        this._setStatusBox('err', 'Ошибка отправки', err.message);
        toast(err.message, 'err');
      } finally {
        if (btn) btn.disabled = false;
      }
    }
  }

  window.GV.encryptRescueEnvelope = encryptEnvelope;
  window.GV.RescueManager = RescueManager;
})();
