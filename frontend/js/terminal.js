(() => {
  const { api, esc, toast } = window.GV;

  const ANSI_COLORS = {
    30: '#52525b',
    31: '#f87171',
    32: '#86efac',
    33: '#fcd34d',
    34: '#93c5fd',
    35: '#d8b4fe',
    36: '#67e8f9',
    37: '#f4f4f5',
    90: '#71717a',
    91: '#fca5a5',
    92: '#bbf7d0',
    93: '#fde68a',
    94: '#bfdbfe',
    95: '#e9d5ff',
    96: '#a5f3fc',
    97: '#ffffff',
  };

  class WebTerminal {
    constructor() {
      this.ws = null;
      this.connected = false;
      this.screenEl = document.getElementById('term-screen');
      this.dotEl = document.getElementById('term-dot');
      this.statusEl = document.getElementById('term-status-label');
      this.lineForm = document.getElementById('term-line-form');
      this.lineInput = document.getElementById('term-line-input');
      this.buffer = '';
      this.history = [];
      this.histIdx = 0;
      this._pingTimer = null;
      this._bindEvents();
    }

    _bindEvents() {
      this.screenEl.addEventListener('keydown', (e) => {
        if (!this.connected) return;
        if ((e.metaKey || e.ctrlKey) && e.code === 'KeyK') return; // let global shortcut work
        if ((e.metaKey || e.ctrlKey) && e.code === 'KeyC' && window.getSelection().toString()) return;
        if ((e.metaKey || e.ctrlKey) && e.code === 'KeyV') return;

        let seq = '';
        if (e.ctrlKey && !e.altKey && !e.metaKey && e.key.length === 1) {
          const code = e.key.toUpperCase().charCodeAt(0) - 64;
          if (code >= 1 && code <= 26) seq = String.fromCharCode(code);
        } else if (e.key === 'Enter') seq = '\r';
        else if (e.key === 'Backspace') seq = '\x7f';
        else if (e.key === 'Tab') seq = '\t';
        else if (e.key === 'Escape') seq = '\x1b';
        else if (e.key === 'ArrowUp') seq = '\x1b[A';
        else if (e.key === 'ArrowDown') seq = '\x1b[B';
        else if (e.key === 'ArrowRight') seq = '\x1b[C';
        else if (e.key === 'ArrowLeft') seq = '\x1b[D';
        else if (e.key === 'Home') seq = '\x1b[H';
        else if (e.key === 'End') seq = '\x1b[F';
        else if (e.key.length === 1 && !e.metaKey && !e.ctrlKey) seq = e.key;

        if (seq) {
          e.preventDefault();
          this.sendInput(seq);
        }
      });

      this.screenEl.addEventListener('paste', (e) => {
        if (!this.connected) return;
        const text = (e.clipboardData || window.clipboardData).getData('text');
        if (text) {
          e.preventDefault();
          this.sendInput(text);
        }
      });

      this.lineForm.addEventListener('submit', (e) => {
        e.preventDefault();
        const cmd = this.lineInput.value;
        this.lineInput.value = '';
        if (cmd.trim()) {
          this.history.push(cmd);
          this.histIdx = this.history.length;
        }
        if (!this.connected) {
          this.connect().then(() => this.sendInput(cmd + '\r'));
        } else {
          this.sendInput(cmd + '\r');
        }
      });

      this.lineInput.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowUp' && this.history.length) {
          e.preventDefault();
          this.histIdx = Math.max(0, this.histIdx - 1);
          this.lineInput.value = this.history[this.histIdx] || '';
        } else if (e.key === 'ArrowDown' && this.history.length) {
          e.preventDefault();
          this.histIdx = Math.min(this.history.length, this.histIdx + 1);
          this.lineInput.value = this.history[this.histIdx] || '';
        }
      });

      document.querySelectorAll('#term-quick-cmds button').forEach((btn) => {
        btn.addEventListener('click', () => {
          const cmd = btn.dataset.cmd || '';
          if (!this.connected) {
            this.connect().then(() => this.sendInput(cmd + '\r'));
          } else {
            this.sendInput(cmd + '\r');
          }
        });
      });

      document.querySelectorAll('.term-key').forEach((btn) => {
        btn.addEventListener('click', () => {
          const raw = btn.dataset.send || '';
          const decoded = raw.replace(/\\u0003/g, '\x03').replace(/\\u000c/g, '\x0c').replace(/\\t/g, '\t');
          this.sendInput(decoded);
          this.screenEl.focus();
        });
      });

      document.getElementById('term-clear-btn').addEventListener('click', () => {
        this.buffer = '';
        this.screenEl.innerHTML = '';
        if (this.connected) this.sendInput('\x0c');
      });

      document.getElementById('term-reconnect-btn').addEventListener('click', () => {
        this.disconnect();
        this.connect();
      });

      window.addEventListener('resize', () => this._sendResize());
    }

    _setStatus(state, label) {
      this.dotEl.className = `dot ${state}`;
      this.statusEl.textContent = label;
    }

    _sendResize() {
      if (!this.connected || !this.ws || this.ws.readyState !== WebSocket.OPEN) return;
      const cols = Math.max(40, Math.floor((this.screenEl.clientWidth - 40) / 8.2));
      const rows = Math.max(14, Math.floor((this.screenEl.clientHeight - 36) / 21));
      this.ws.send(JSON.stringify({ type: 'resize', cols, rows }));
    }

    sendInput(data) {
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
      this.ws.send(JSON.stringify({ type: 'input', data }));
    }

    _renderAnsi(text) {
      // Handle screen clear escape sequence
      if (text.includes('\x1b[2J') || text.includes('\x1b[H\x1b[J')) {
        this.buffer = '';
        text = text.replace(/\x1b\[2J|\x1b\[H|\x1b\[J/g, '');
      }
      // Strip OSC title sequences and non-SGR CSI control codes
      const cleaned = text
        .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
        .replace(/\x1b\[\??[0-9;]*[A-LN-Za-ln-z]/g, '')
        .replace(/\r\n/g, '\n')
        .replace(/\r/g, '');

      // Handle backspace edits simply
      let combined = this.buffer + cleaned;
      while (combined.includes('\x08')) {
        combined = combined.replace(/[^\n]\x08/, '').replace(/^\x08/, '');
      }
      if (combined.length > 65000) {
        combined = combined.slice(-55000);
      }
      this.buffer = combined;

      // Convert ANSI SGR color codes to spans
      const parts = combined.split(/(\x1b\[[0-9;]*m)/g);
      let html = '';
      let openSpan = false;
      for (const part of parts) {
        if (part.startsWith('\x1b[') && part.endsWith('m')) {
          const codes = part.slice(2, -1).split(';').map(Number);
          if (openSpan) {
            html += '</span>';
            openSpan = false;
          }
          if (codes.includes(0) || part === '\x1b[m') continue;
          let color = '';
          let bold = false;
          for (const c of codes) {
            if (c === 1) bold = true;
            if (ANSI_COLORS[c]) color = ANSI_COLORS[c];
          }
          if (color || bold) {
            const style = `${color ? `color:${color};` : ''}${bold ? 'font-weight:600;' : ''}`;
            html += `<span style="${style}">`;
            openSpan = true;
          }
        } else {
          html += esc(part);
        }
      }
      if (openSpan) html += '</span>';
      this.screenEl.innerHTML = html;
      this.screenEl.scrollTop = this.screenEl.scrollHeight;
    }

    async connect() {
      if (this.ws && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING)) {
        return;
      }
      this._setStatus('warn', 'Подключение к PTY...');
      try {
        const { ticket } = await api.post('/api/terminal/ticket', {});
        const url = api.wsUrl(`/api/ws/terminal?ticket=${encodeURIComponent(ticket)}`);
        const ws = new WebSocket(url);
        this.ws = ws;

        ws.onopen = () => {
          this.connected = true;
          this._setStatus('ok', 'root@OpenWrt — ash (подключено)');
          this._sendResize();
          this.screenEl.focus();
          clearInterval(this._pingTimer);
          this._pingTimer = setInterval(() => {
            if (ws.readyState === WebSocket.OPEN) {
              ws.send(JSON.stringify({ type: 'ping' }));
            }
          }, 25000);
        };

        ws.onmessage = (ev) => {
          try {
            const msg = JSON.parse(ev.data);
            if (msg.type === 'output' && typeof msg.data === 'string') {
              this._renderAnsi(msg.data);
            }
          } catch {
            // ignore
          }
        };

        ws.onclose = () => {
          this.connected = false;
          clearInterval(this._pingTimer);
          this._setStatus('err', 'Сессия закрыта — нажми «Переподключить»');
        };

        ws.onerror = () => {
          this._setStatus('err', 'Ошибка WebSocket PTY');
        };
      } catch (err) {
        this._setStatus('err', 'Не удалось открыть терминал');
        toast(err.message || 'Ошибка открытия терминала', 'err');
      }
    }

    disconnect() {
      clearInterval(this._pingTimer);
      this.connected = false;
      if (this.ws) {
        try {
          this.ws.close();
        } catch {}
        this.ws = null;
      }
    }
  }

  // Quick ⌘K modal shell (one-shot REST exec — works even if WS is paused)
  function initQuickShell(onOpenFull) {
    const dlg = document.getElementById('quick-shell-dialog');
    const log = document.getElementById('quick-shell-log');
    const form = document.getElementById('quick-shell-form');
    const input = document.getElementById('quick-shell-input');
    const screen = document.getElementById('quick-shell-screen');
    const history = [];
    let idx = 0;

    document.getElementById('quick-shell-full').addEventListener('click', () => {
      dlg.close();
      onOpenFull();
    });

    screen.addEventListener('click', () => {
      if (!window.getSelection().toString()) input.focus();
    });

    input.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowUp' && history.length) {
        e.preventDefault();
        idx = Math.max(0, idx - 1);
        input.value = history[idx] || '';
      } else if (e.key === 'ArrowDown' && history.length) {
        e.preventDefault();
        idx = Math.min(history.length, idx + 1);
        input.value = history[idx] || '';
      }
    });

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const cmd = input.value.trim();
      input.value = '';
      if (!cmd) return;
      history.push(cmd);
      idx = history.length;

      if (cmd === 'clear') {
        log.textContent = '';
        return;
      }
      if (cmd === 'exit') {
        dlg.close();
        return;
      }
      if (cmd === 'help') {
        log.append(
          `\ngv ~ # help\nВыполняет любую shell-команду на OpenWrt (uptime, df -h, free -h, logread -l 20, /etc/init.d/mihomo status).\nКоманды оболочки: clear, exit. Для интерактивного PTY нажми «Полный терминал ↗».\n`
        );
        screen.scrollTop = screen.scrollHeight;
        return;
      }

      log.append(`\ngv ~ # ${cmd}\n`);
      screen.scrollTop = screen.scrollHeight;
      input.disabled = true;
      try {
        const res = await api.post('/api/terminal/exec', { command: cmd });
        log.append((res.output || '(пустой вывод)').trimEnd() + '\n');
      } catch (err) {
        log.append(`Ошибка: ${err.message}\n`);
      } finally {
        input.disabled = false;
        input.focus();
        screen.scrollTop = screen.scrollHeight;
      }
    });

    return {
      open() {
        if (!dlg.open) dlg.showModal();
        setTimeout(() => input.focus(), 30);
      },
      toggle() {
        if (dlg.open) dlg.close();
        else this.open();
      },
    };
  }

  window.GV.WebTerminal = WebTerminal;
  window.GV.initQuickShell = initQuickShell;
})();
