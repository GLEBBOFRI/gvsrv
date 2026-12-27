(() => {
  const { api, esc, fmtBytes, fmtDateTime, toast } = window.GV;

  const MERGE_HINTS = {
    smart_merge:
      'Обновляет серверы, группы и правила из нового конфига, и <strong>автоматически вшивает эталон роутера</strong>: <span class="mono">external-controller: 9090</span>, <span class="mono">tun</span>, <span class="mono">dns</span>, правила <span class="mono">detron.ru</span>, <span class="mono">api.github.com (DIRECT)</span> и <span class="mono">stasuck-llm</span>.',
    proxies_only:
      'Обновляет <strong>только список VPN-серверов</strong> и подставляет их в существующие группы. Все правила маршрутизации и эталон роутера остаются на месте.',
    full_replace:
      'Берёт твой YAML целиком и при включённой галочке ниже <strong>сам дописывает</strong> <span class="mono">external-controller</span>, <span class="mono">tun</span>, DNS-политику, правила <span class="mono">detron.ru</span>, <span class="mono">api.github.com DIRECT</span> и <span class="mono">stasuck-llm</span>.',
  };

  class VpnManager {
    constructor(confirmFn) {
      this.confirmFn = confirmFn;
      this.status = null;
      this.activeGroup = '';
      this.activeVtab = 'nodes';
      this.mergeMode = 'smart_merge';
      this.selectedFile = null;
      this.lastPreviewYaml = '';
      this.pendingSubId = null;
      this._bindEvents();
    }

    _bindEvents() {
      // Subtabs
      document.querySelectorAll('#vpn-subtabs button').forEach((btn) => {
        btn.addEventListener('click', () => {
          this.switchSubtab(btn.dataset.vtab);
        });
      });

      // Mode segment (rule / global / direct)
      document.querySelectorAll('#vpn-mode-segment button').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const mode = btn.dataset.mode;
          try {
            await api.put('/api/vpn/mode', { mode });
            toast(`Режим Mihomo: ${mode.toUpperCase()}`, 'ok');
            this.loadStatus();
          } catch (err) {
            toast(err.message, 'err');
          }
        });
      });

      // Restart Mihomo
      document.getElementById('vpn-restart-btn').addEventListener('click', async () => {
        const ok = await this.confirmFn(
          'Перезапустить Mihomo?',
          'VPN-соединение прервётся на 2–3 секунды, после чего все правила и туннель восстановятся.'
        );
        if (!ok) return;
        try {
          await api.post('/api/services/mihomo/restart', {});
          toast('Mihomo перезапущен', 'ok');
          setTimeout(() => this.loadStatus(), 1500);
        } catch (err) {
          toast(err.message, 'err');
        }
      });

      // Node search
      document.getElementById('vpn-node-search').addEventListener('input', () => this.renderNodes());

      // Ping all in current group
      document.getElementById('vpn-ping-all').addEventListener('click', () => this.pingCurrentGroup());

      // Merge mode segment
      document.querySelectorAll('#vpn-merge-mode button').forEach((btn) => {
        btn.addEventListener('click', () => {
          this.mergeMode = btn.dataset.merge;
          document.querySelectorAll('#vpn-merge-mode button').forEach((b) => {
            b.setAttribute('aria-pressed', String(b === btn));
          });
          document.getElementById('vpn-merge-hint').innerHTML = MERGE_HINTS[this.mergeMode] || '';
        });
      });

      // Dropzone
      const dropzone = document.getElementById('vpn-dropzone');
      const fileInput = document.getElementById('vpn-file-input');

      const acceptFile = (file) => {
        if (!file) return;
        this.selectedFile = file;
        dropzone.classList.add('loaded');
        document.getElementById('dropzone-title').textContent = `Файл выбран: ${file.name}`;
        document.getElementById('dropzone-sub').textContent = `${fmtBytes(file.size)} · нажми «Проверить конфиг»`;
        document.getElementById('vpn-sub-url').value = '';
        document.getElementById('vpn-raw-paste').value = '';
        this.pendingSubId = null;
      };

      dropzone.addEventListener('click', () => fileInput.click());
      dropzone.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          fileInput.click();
        }
      });
      fileInput.addEventListener('change', () => acceptFile(fileInput.files[0]));

      ['dragenter', 'dragover'].forEach((ev) => {
        dropzone.addEventListener(ev, (e) => {
          e.preventDefault();
          dropzone.classList.add('dragover');
        });
      });
      ['dragleave', 'drop'].forEach((ev) => {
        dropzone.addEventListener(ev, (e) => {
          e.preventDefault();
          dropzone.classList.remove('dragover');
        });
      });
      dropzone.addEventListener('drop', (e) => {
        const f = e.dataTransfer.files && e.dataTransfer.files[0];
        if (f) acceptFile(f);
      });

      // Clear upload form
      document.getElementById('vpn-clear-upload').addEventListener('click', () => {
        this.clearUpload();
      });

      // Preview config button
      document.getElementById('vpn-preview-btn').addEventListener('click', () => this.runPreview());

      // Save subscription inline from upload form
      document.getElementById('vpn-save-sub-inline').addEventListener('click', async () => {
        const url = document.getElementById('vpn-sub-url').value.trim();
        if (!url) {
          toast('Сначала вставь URL подписки', 'err');
          return;
        }
        try {
          const host = new URL(url).hostname;
          await api.post('/api/vpn/subscriptions', {
            name: `Подписка (${host})`,
            url,
            mode: this.mergeMode,
          });
          toast('Подписка сохранена во вкладке «Подписки»', 'ok');
          this.loadSubscriptions();
        } catch (err) {
          toast(err.message, 'err');
        }
      });

      // Apply validated config
      document.getElementById('vpn-apply-btn').addEventListener('click', () => this.applyPreview());

      // Subscriptions form
      document.getElementById('sub-add-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const name = document.getElementById('sub-name').value.trim();
        const url = document.getElementById('sub-url').value.trim();
        const mode = document.getElementById('sub-mode').value;
        try {
          await api.post('/api/vpn/subscriptions', { name, url, mode });
          document.getElementById('sub-name').value = '';
          document.getElementById('sub-url').value = '';
          toast('Подписка добавлена', 'ok');
          this.loadSubscriptions();
        } catch (err) {
          toast(err.message, 'err');
        }
      });

      // YAML Editor buttons
      document.getElementById('editor-reload-btn').addEventListener('click', () => this.loadEditor());
      document.getElementById('editor-download-btn').addEventListener('click', () => {
        const content = document.getElementById('yaml-editor-area').value;
        const blob = new Blob([content], { type: 'text/yaml;charset=utf-8' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = `mihomo-config-${new Date().toISOString().slice(0, 10)}.yaml`;
        a.click();
        URL.revokeObjectURL(a.href);
      });
      document.getElementById('editor-test-btn').addEventListener('click', () => this.testEditorYaml());
      document.getElementById('editor-save-btn').addEventListener('click', () => this.saveEditorYaml());

      // Backups refresh
      document.getElementById('backups-refresh-btn').addEventListener('click', () => this.loadBackups());

      // Overlay editor buttons
      document.getElementById('overlay-save-btn')?.addEventListener('click', () => this.saveOverlay(false));
      document.getElementById('overlay-save-apply-btn')?.addEventListener('click', () => this.saveOverlay(true));
    }

    switchSubtab(vtab) {
      this.activeVtab = vtab;
      document.querySelectorAll('#vpn-subtabs button').forEach((b) => {
        b.setAttribute('aria-pressed', String(b.dataset.vtab === vtab));
      });
      document.querySelectorAll('.vtab-panel').forEach((p) => {
        p.hidden = p.id !== `vtab-${vtab}`;
      });
      if (vtab === 'nodes') this.loadStatus();
      else if (vtab === 'upload') this.loadOverlay();
      else if (vtab === 'subs') this.loadSubscriptions();
      else if (vtab === 'editor') this.loadEditor();
      else if (vtab === 'backups') this.loadBackups();
    }

    clearUpload() {
      this.selectedFile = null;
      this.lastPreviewYaml = '';
      this.pendingSubId = null;
      document.getElementById('vpn-file-input').value = '';
      document.getElementById('vpn-sub-url').value = '';
      document.getElementById('vpn-raw-paste').value = '';
      const dz = document.getElementById('vpn-dropzone');
      dz.classList.remove('loaded');
      document.getElementById('dropzone-title').innerHTML = 'Перетащи <span class="mono">config.yaml</span> сюда';
      document.getElementById('dropzone-sub').textContent = 'или нажми, чтобы выбрать файл с устройства (до 6 МБ)';
      document.getElementById('vpn-preview-empty').hidden = false;
      document.getElementById('vpn-preview-result').hidden = true;
    }

    async loadStatus() {
      try {
        const data = await api.get('/api/vpn/status');
        this.status = data;

        const ver = data.version || 'offline';
        const tun = data.tun_enabled ? 'TUN активен' : 'TUN выкл';
        document.getElementById('vpn-meta-line').textContent = `Mihomo ${ver} · ${tun}`;

        document.querySelectorAll('#vpn-mode-segment button').forEach((b) => {
          b.setAttribute('aria-pressed', String(b.dataset.mode === (data.mode || 'rule').toLowerCase()));
        });

        document.getElementById('vpn-traffic-inline').innerHTML = `
          <span>Соединения: <strong>${data.connections_count || 0}</strong></span>
          <span>↓ ${fmtBytes(data.download_total)}</span>
          <span>↑ ${fmtBytes(data.upload_total)}</span>
        `;

        const visibleGroups = (data.groups || []).filter((g) => !g.hidden);
        if (!this.activeGroup || !visibleGroups.some((g) => g.name === this.activeGroup)) {
          this.activeGroup = visibleGroups[0] ? visibleGroups[0].name : '';
        }

        const pillsEl = document.getElementById('vpn-group-pills');
        pillsEl.innerHTML = visibleGroups
          .map(
            (g) => `
          <button type="button" class="group-pill ${g.name === this.activeGroup ? 'active' : ''}" data-group="${esc(g.name)}">
            ${esc(g.name)} <span class="muted" style="opacity:.7;margin-left:4px">${g.all.length}</span>
          </button>`
          )
          .join('');

        pillsEl.querySelectorAll('button').forEach((btn) => {
          btn.addEventListener('click', () => {
            this.activeGroup = btn.dataset.group;
            pillsEl.querySelectorAll('button').forEach((b) => b.classList.toggle('active', b === btn));
            this.renderNodes();
          });
        });

        this.renderNodes();
        return data;
      } catch (err) {
        toast(err.message, 'err');
        return null;
      }
    }

    renderNodes() {
      const grid = document.getElementById('vpn-node-grid');
      if (!this.status || !this.activeGroup) {
        grid.innerHTML = '<div class="card pad-lg muted">Mihomo API не отвечает или группы не найдены.</div>';
        return;
      }
      const group = (this.status.groups || []).find((g) => g.name === this.activeGroup);
      if (!group) return;

      const q = document.getElementById('vpn-node-search').value.trim().toLowerCase();
      const proxies = this.status.proxies || {};
      const list = group.all.filter((name) => !q || name.toLowerCase().includes(q));
      const canSelect = group.type === 'Selector' || group.type === 'select';

      grid.innerHTML = list
        .map((name) => {
          const info = proxies[name] || {};
          const active = group.now === name;
          const delay = info.delay;
          let delayLabel = '—';
          let delayCls = '';
          if (typeof delay === 'number' && delay > 0) {
            delayLabel = `${delay} ms`;
            delayCls = delay < 110 ? 'fast' : delay < 260 ? 'mid' : 'slow';
          } else if (delay === 0) {
            delayLabel = 'timeout';
            delayCls = 'dead';
          }
          return `
            <button type="button" class="node-card ${active ? 'active' : ''}" data-node="${esc(name)}" ${
            canSelect ? '' : 'title="Автоматическая группа"'
          }>
              <div class="node-name">${esc(name)}</div>
              <div class="node-foot">
                <span class="node-type">${esc(info.type || 'proxy')}</span>
                <span class="delay-pill tabular ${delayCls}">${delayLabel}</span>
              </div>
            </button>
          `;
        })
        .join('');

      grid.querySelectorAll('.node-card').forEach((card) => {
        card.addEventListener('click', async () => {
          const node = card.dataset.node;
          if (!canSelect) {
            toast(`Группа «${group.name}» автоматическая (${group.type}). Выбирай сервер в группе «Прокси».`);
            return;
          }
          try {
            await api.put(`/api/vpn/group/${encodeURIComponent(group.name)}`, { proxy: node });
            group.now = node;
            this.renderNodes();
            toast(`Выбран узел: ${node}`, 'ok');
          } catch (err) {
            toast(err.message, 'err');
          }
        });
      });
    }

    async pingCurrentGroup() {
      if (!this.status || !this.activeGroup) return;
      const group = (this.status.groups || []).find((g) => g.name === this.activeGroup);
      if (!group || !group.all.length) return;
      const btn = document.getElementById('vpn-ping-all');
      btn.disabled = true;
      const orig = btn.innerHTML;
      btn.textContent = 'Проверка пинга...';
      try {
        const res = await api.post('/api/vpn/delay', { names: group.all });
        const delays = res.delays || {};
        for (const [name, ms] of Object.entries(delays)) {
          if (this.status.proxies[name]) {
            this.status.proxies[name].delay = ms === null ? 0 : ms;
          }
        }
        this.renderNodes();
        toast('Пинг серверов обновлён', 'ok');
      } catch (err) {
        toast(err.message, 'err');
      } finally {
        btn.disabled = false;
        btn.innerHTML = orig;
      }
    }

    async runPreview(overrideOpts = null) {
      const btn = document.getElementById('vpn-preview-btn');
      btn.disabled = true;
      const orig = btn.innerHTML;
      btn.textContent = 'Проверка mihomo -t...';
      try {
        const mode = overrideOpts?.mode || this.mergeMode;
        const preserve =
          overrideOpts?.preserve !== undefined
            ? overrideOpts.preserve
            : document.getElementById('vpn-preserve-infra').checked;

        let res;
        if (!overrideOpts && this.selectedFile) {
          const fd = new FormData();
          fd.append('file', this.selectedFile);
          fd.append('mode', mode);
          fd.append('preserve_router_blocks', String(preserve));
          res = await api.request('/api/vpn/config/upload-preview', { method: 'POST', body: fd });
        } else {
          const url = overrideOpts?.url ?? document.getElementById('vpn-sub-url').value.trim();
          const content = overrideOpts?.content ?? document.getElementById('vpn-raw-paste').value.trim();
          if (!url && !content) {
            toast('Загрузи файл, вставь ссылку подписки или YAML-текст', 'err');
            return;
          }
          res = await api.post('/api/vpn/config/preview', {
            url,
            content,
            mode,
            preserve_router_blocks: preserve,
          });
        }
        this.renderPreview(res);
      } catch (err) {
        toast(err.message, 'err');
      } finally {
        btn.disabled = false;
        btn.innerHTML = orig;
      }
    }

    renderPreview(res) {
      document.getElementById('vpn-preview-empty').hidden = true;
      document.getElementById('vpn-preview-result').hidden = false;

      this.lastPreviewYaml = res.yaml || '';
      const valid = Boolean(res.valid);
      const banner = document.getElementById('vpn-valid-banner');
      banner.className = `preview-status-bar ${valid ? 'ok' : 'err'}`;
      banner.innerHTML = valid
        ? `<span>✓ Проверка mihomo -t пройдена успешно</span><span class="tag ok">${esc(res.detected_format)}</span>`
        : `<span>✕ Ошибка валидации mihomo -t — применять нельзя</span>`;

      const s = res.summary || {};
      document.getElementById('vpn-diff-stats').innerHTML = `
        <div class="diff-stat-box"><span>Серверов станет</span><strong class="tabular">${s.new_proxy_count ?? 0}</strong></div>
        <div class="diff-stat-box"><span>Добавлено</span><strong class="tabular" style="color:var(--ok)">+${s.added_count ?? 0}</strong></div>
        <div class="diff-stat-box"><span>Удалено</span><strong class="tabular" style="color:var(--err)">-${s.removed_count ?? 0}</strong></div>
      `;

      const preserved = [];
      if (s.main_group) preserved.push(`Группа: ${s.main_group}`);
      if (s.controller) preserved.push(`API ${s.controller} ✓`);
      if (s.has_tun) preserved.push('TUN ✓');
      if (s.has_listeners) preserved.push('stasuck-llm ✓');
      if (s.detron_rules_count) preserved.push(`detron.ru (${s.detron_rules_count}) ✓`);
      if (s.has_github_direct) preserved.push('GitHub DIRECT ✓');
      (s.preserved || []).slice(0, 4).forEach((k) => {
        if (!['tun', 'external-controller', 'listeners'].includes(k) && !k.startsWith('pinned-rules')) {
          preserved.push(k);
        }
      });
      document.getElementById('vpn-preserved-list').innerHTML = preserved
        .map((p) => `<span class="tag ok">${esc(p)}</span>`)
        .join('');

      const diffLists = document.getElementById('vpn-diff-lists');
      let listHtml = '';
      if (s.added && s.added.length) {
        listHtml += `<div><div class="small muted" style="margin-bottom:5px">Новые узлы:</div><div class="diff-chip-list">${s.added
          .map((n) => `<span class="tag ok">+ ${esc(n)}</span>`)
          .join('')}</div></div>`;
      }
      if (s.removed && s.removed.length) {
        listHtml += `<div><div class="small muted" style="margin-bottom:5px">Убранные узлы:</div><div class="diff-chip-list">${s.removed
          .map((n) => `<span class="tag err">− ${esc(n)}</span>`)
          .join('')}</div></div>`;
      }
      diffLists.innerHTML = listHtml;

      document.getElementById('vpn-check-log').textContent = res.check_output || '(пусто)';
      document.getElementById('vpn-preview-yaml').value = this.lastPreviewYaml;
      document.getElementById('vpn-apply-btn').disabled = !valid;
    }

    async applyPreview() {
      const yamlText = document.getElementById('vpn-preview-yaml').value;
      if (!yamlText.trim()) return;
      const btn = document.getElementById('vpn-apply-btn');
      btn.disabled = true;
      const orig = btn.innerHTML;
      btn.textContent = 'Применяем и перезагружаем Mihomo...';
      try {
        const forceRestart = document.getElementById('vpn-force-restart').checked;
        const res = await api.post('/api/vpn/config/apply', {
          yaml: yamlText,
          force_restart: forceRestart,
          subscription_id: this.pendingSubId,
        });
        toast(`${res.message} Бэкап: ${res.backup}`, 'ok');
        this.pendingSubId = null;
        await this.loadStatus();
        this.switchSubtab('nodes');
      } catch (err) {
        toast(err.message, 'err');
      } finally {
        btn.disabled = false;
        btn.innerHTML = orig;
      }
    }

    async loadSubscriptions() {
      const box = document.getElementById('subs-list');
      try {
        const { subscriptions } = await api.get('/api/vpn/subscriptions');
        if (!subscriptions.length) {
          box.innerHTML = '<p class="muted small" style="padding:18px 0">Пока нет сохранённых подписок. Добавь ссылку выше, чтобы обновлять серверы в один клик.</p>';
          return;
        }
        box.innerHTML = subscriptions
          .map(
            (s) => `
          <div class="list-row">
            <div>
              <b>${esc(s.name)}</b>
              <div class="muted small mono truncate" style="max-width:520px;margin-top:2px">${esc(s.url)}</div>
              <div class="muted small" style="margin-top:4px">
                Режим: <span class="tag">${esc(s.mode)}</span>
                ${s.last_updated ? `· Обновлено ${fmtDateTime(s.last_updated)} (${s.last_count ?? '?'} серверов)` : '· Ещё не обновлялась'}
              </div>
            </div>
            <div class="svc-actions">
              <button type="button" class="pill sm" data-sub-pull="${esc(s.id)}">Проверить и обновить</button>
              <button type="button" class="iconbtn" data-sub-del="${esc(s.id)}" title="Удалить">
                <svg><use href="#i-trash" /></svg>
              </button>
            </div>
          </div>`
          )
          .join('');

        box.querySelectorAll('[data-sub-pull]').forEach((btn) => {
          btn.addEventListener('click', () => {
            const sub = subscriptions.find((x) => x.id === btn.dataset.subPull);
            if (!sub) return;
            this.pendingSubId = sub.id;
            this.mergeMode = sub.mode || 'smart_merge';
            document.getElementById('vpn-sub-url').value = sub.url;
            document.querySelectorAll('#vpn-merge-mode button').forEach((b) => {
              b.setAttribute('aria-pressed', String(b.dataset.merge === this.mergeMode));
            });
            document.getElementById('vpn-merge-hint').innerHTML = MERGE_HINTS[this.mergeMode] || '';
            this.switchSubtab('upload');
            this.runPreview({ url: sub.url, content: '', mode: this.mergeMode, preserve: true });
          });
        });

        box.querySelectorAll('[data-sub-del]').forEach((btn) => {
          btn.addEventListener('click', async () => {
            try {
              await api.del(`/api/vpn/subscriptions/${encodeURIComponent(btn.dataset.subDel)}`);
              toast('Подписка удалена');
              this.loadSubscriptions();
            } catch (err) {
              toast(err.message, 'err');
            }
          });
        });
      } catch (err) {
        box.innerHTML = `<div class="inline-error">${esc(err.message)}</div>`;
      }
    }

    async loadEditor() {
      const area = document.getElementById('yaml-editor-area');
      const meta = document.getElementById('editor-meta');
      document.getElementById('editor-check-banner').hidden = true;
      try {
        const res = await api.get('/api/vpn/config');
        area.value = res.yaml || '';
        const lines = area.value.split('\n').length;
        meta.textContent = `${res.path} · ${lines} строк · ${fmtBytes(new Blob([area.value]).size)}`;
      } catch (err) {
        toast(err.message, 'err');
      }
    }

    async testEditorYaml() {
      const yaml = document.getElementById('yaml-editor-area').value;
      const banner = document.getElementById('editor-check-banner');
      try {
        const res = await api.post('/api/vpn/config/preview', {
          content: yaml,
          mode: 'full_replace',
          preserve_router_blocks: false,
        });
        banner.hidden = false;
        banner.className = `preview-status-bar ${res.valid ? 'ok' : 'err'}`;
        banner.textContent = res.valid
          ? '✓ mihomo -t: синтаксис и структура полностью валидны'
          : `✕ Ошибка mihomo -t: ${res.check_output}`;
      } catch (err) {
        banner.hidden = false;
        banner.className = 'preview-status-bar err';
        banner.textContent = `✕ ${err.message}`;
      }
    }

    async saveEditorYaml() {
      const yaml = document.getElementById('yaml-editor-area').value;
      const ok = await this.confirmFn(
        'Сохранить config.yaml?',
        'Перед заменой автоматически создастся резервная копия, а сам файл пройдёт проверку mihomo -t.'
      );
      if (!ok) return;
      try {
        const res = await api.post('/api/vpn/config/apply', { yaml, force_restart: false });
        toast(`${res.message} Бэкап: ${res.backup}`, 'ok');
        this.loadStatus();
      } catch (err) {
        toast(err.message, 'err');
      }
    }

    async loadBackups() {
      const box = document.getElementById('backups-list');
      try {
        const { backups } = await api.get('/api/vpn/backups');
        if (!backups.length) {
          box.innerHTML = '<p class="muted small" style="padding:18px 0">Бэкапов пока нет — первый появится автоматически при следующем обновлении конфига.</p>';
          return;
        }
        box.innerHTML = backups
          .map(
            (b) => `
          <div class="list-row">
            <div>
              <b class="mono">${esc(b.name)}</b>
              <div class="muted small tabular" style="margin-top:2px">
                ${fmtDateTime(b.mtime)} · ${fmtBytes(b.size)}${b.proxy_count !== null ? ` · ${b.proxy_count} серверов` : ''}
              </div>
            </div>
            <div></div>
            <div class="svc-actions">
              <button type="button" class="pill ghost xs" data-b-dl="${esc(b.name)}">Скачать</button>
              <button type="button" class="pill xs" data-b-restore="${esc(b.name)}">Откатить</button>
            </div>
          </div>`
          )
          .join('');

        box.querySelectorAll('[data-b-dl]').forEach((btn) => {
          btn.addEventListener('click', async () => {
            const name = btn.dataset.bDl;
            try {
              const txt = await api.request(`/api/vpn/backups/${encodeURIComponent(name)}/download`, {
                rawText: true,
              });
              const blob = new Blob([txt], { type: 'text/yaml;charset=utf-8' });
              const a = document.createElement('a');
              a.href = URL.createObjectURL(blob);
              a.download = name;
              a.click();
              URL.revokeObjectURL(a.href);
            } catch (err) {
              toast(err.message, 'err');
            }
          });
        });

        box.querySelectorAll('[data-b-restore]').forEach((btn) => {
          btn.addEventListener('click', async () => {
            const name = btn.dataset.bRestore;
            const ok = await this.confirmFn(
              `Откатить на ${name}?`,
              'Текущий конфиг тоже сохранится в бэкап, затем Mihomo перезагрузится на выбранную копию.'
            );
            if (!ok) return;
            try {
              const res = await api.post(`/api/vpn/backups/${encodeURIComponent(name)}/restore`, {});
              toast(`Конфиг восстановлен (${res.message})`, 'ok');
              this.loadStatus();
              this.loadBackups();
            } catch (err) {
              toast(err.message, 'err');
            }
          });
        });
      } catch (err) {
        box.innerHTML = `<div class="inline-error">${esc(err.message)}</div>`;
      }
    }

    async loadOverlay() {
      const rulesEl = document.getElementById('overlay-rules-area');
      const ctrlEl = document.getElementById('overlay-controller');
      const lstEl = document.getElementById('overlay-listeners-view');
      const badgeEl = document.getElementById('overlay-summary-badge');
      if (!rulesEl) return;
      try {
        const res = await api.get('/api/vpn/overlay');
        const ov = res.overlay || {};
        const infra = ov.router_infra || {};
        if (ctrlEl) ctrlEl.value = infra['external-controller'] || '0.0.0.0:9090';
        const rules = ov.pinned_rules || [];
        rulesEl.value = rules.join('\n');
        const listeners = ov.listeners || [];
        if (lstEl) {
          lstEl.innerHTML = listeners.length
            ? listeners
                .map(
                  (l) =>
                    `<span class="tag ok mono">${esc(l.name || 'listener')} (${esc(l.listen || '127.0.0.1')}:${esc(
                      String(l.port || '')
                    )} → ${esc(l.proxy || '')})</span>`
                )
                .join('')
            : '<span class="muted small">Нет закреплённых listener-ов</span>';
        }
        if (badgeEl) badgeEl.textContent = `${rules.length} правил · ${listeners.length} listener`;
      } catch (err) {
        if (badgeEl) badgeEl.textContent = 'Ошибка загрузки';
      }
    }

    async saveOverlay(applyNow = false) {
      const rulesEl = document.getElementById('overlay-rules-area');
      const ctrlEl = document.getElementById('overlay-controller');
      if (!rulesEl) return;
      const pinned_rules = rulesEl.value
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);
      const external_controller = ctrlEl ? ctrlEl.value.trim() : '';
      try {
        const res = await api.put('/api/vpn/overlay', {
          pinned_rules,
          external_controller: external_controller || null,
          apply_now: applyNow,
        });
        toast(
          applyNow && res.apply
            ? `Эталон сохранён и применён (${res.apply.message})`
            : 'Эталон кастомов сохранён',
          'ok'
        );
        this.loadOverlay();
      } catch (err) {
        toast(err.message, 'err');
      }
    }
  }

  window.GV.VpnManager = VpnManager;
})();
