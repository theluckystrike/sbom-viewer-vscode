/* global acquireVsCodeApi */
(function () {
  'use strict';
  const vscode = acquireVsCodeApi();
  const app = document.getElementById('app');

  let state = {
    name: '',
    summary: null,
    pageSize: 100,
    page: 0,
    total: 0,
    rows: [],
    selected: null,
    tab: 'components',
    req: 0,
  };

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function post(msg) {
    state.req += 1;
    vscode.postMessage({ ...msg, req: state.req });
  }

  function fmtSize(n) {
    if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${n} B`;
  }

  function renderShell() {
    const s = state.summary;
    const copyleftChip = s.copyleftCount > 0 ? `<span class="chip bad"><b>Copyleft:</b> ${s.copyleftCount}</span>` : '<span class="chip"><b>Copyleft:</b> 0</span>';
    const warnChip = s.warningCount > 0 ? `<span class="chip warn"><b>Warnings:</b> ${s.warningCount}</span>` : '';

    app.innerHTML = `
      <div class="top">
        <div class="title">
          <span class="name">${esc(state.name)}</span>
          <span class="kind">${esc(s.format)} · ${fmtSize(s.fileSize)} · 100% offline</span>
        </div>
        <div class="summary">
          <span class="chip"><b>Components:</b> ${s.componentCount}</span>
          <span class="chip"><b>Deps:</b> ${s.dependencyEdgeCount}</span>
          <span class="chip"><b>Licenses:</b> ${s.licenseCount}</span>
          ${copyleftChip}
          <span class="chip"><b>Missing Hash:</b> ${s.missingHashCount}</span>
          ${warnChip}
        </div>
        <div class="toolbar">
          <input id="q" type="search" placeholder="Filter by package, PURL, version or license..." />
          <select id="statusFilter">
            <option value="">All components</option>
            <option value="copyleft">Copyleft licenses</option>
            <option value="unknown">Unknown licenses</option>
            <option value="missing-hash">Missing hashes</option>
            <option value="error">Errors</option>
            <option value="warning">Warnings</option>
            <option value="ok">Clean</option>
          </select>
          <button id="filterBtn" type="button">Filter</button>
          <span class="sep"></span>
          <div id="protools"></div>
        </div>
        <div class="tabs">
          <button class="tab on" data-tab="components" type="button">Components (${s.componentCount})</button>
          <button class="tab" data-tab="licenses" type="button">Licenses (${s.licenseCount})</button>
          <button class="tab" data-tab="deps" type="button">Dependencies (${s.dependencyEdgeCount})</button>
          <button class="tab" data-tab="findings" type="button">Findings (${s.errorCount + s.warningCount})</button>
        </div>
        <div id="hint" class="hint"></div>
      </div>
      <div class="main">
        <div id="leftPane" class="tablewrap"></div>
        <div id="detail" class="detail"><p class="muted">Select a component to inspect its PURL, hashes, dependencies and findings.</p></div>
      </div>
      <div class="pager">
        <button id="prev" type="button">Prev</button>
        <span id="pageInfo"></span>
        <button id="next" type="button">Next</button>
      </div>
    `;

    const q = document.getElementById('q');
    const stSel = document.getElementById('statusFilter');
    const runFilter = () => {
      state.page = 0;
      post({ type: 'filter', filter: { text: q.value, status: stSel.value } });
    };
    document.getElementById('filterBtn').addEventListener('click', runFilter);
    q.addEventListener('keydown', (e) => { if (e.key === 'Enter') runFilter(); });
    stSel.addEventListener('change', runFilter);

    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach((b) => b.classList.remove('on'));
        btn.classList.add('on');
        state.tab = btn.dataset.tab;
        renderPane();
      });
    });

    document.getElementById('prev').addEventListener('click', () => {
      if (state.page > 0) { state.page -= 1; loadPage(); }
    });
    document.getElementById('next').addEventListener('click', () => {
      if ((state.page + 1) * state.pageSize < state.total) { state.page += 1; loadPage(); }
    });
  }

  function loadPage() {
    post({ type: 'page', from: state.page * state.pageSize, n: state.pageSize });
  }

  function renderPane() {
    const left = document.getElementById('leftPane');
    const pager = document.querySelector('.pager');
    const s = state.summary;

    if (state.tab === 'licenses') {
      pager.style.display = 'none';
      const rows = (s.licenses || []).map((l) => `<tr>
        <td><code>${esc(l.license)}</code></td>
        <td class="${l.category === 'copyleft' ? 'bad' : ''}">${esc(l.category)}</td>
        <td class="num"><strong>${l.count}</strong></td>
        <td>${esc(l.components.slice(0, 6).join(', '))}${l.components.length > 6 ? ` (+${l.components.length - 6})` : ''}</td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid">
        <thead><tr><th>SPDX License</th><th>Category</th><th class="num">Packages</th><th>Sample Components</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="4" class="muted">No licenses declared.</td></tr>'}</tbody>
      </table>`;
      return;
    }

    if (state.tab === 'deps') {
      pager.style.display = 'none';
      const rows = (s.edges || []).map((e) => `<tr>
        <td><strong>${esc(e.from)}</strong></td>
        <td><code>${esc(e.type)}</code></td>
        <td>${esc(e.to)}</td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid">
        <thead><tr><th>From Component</th><th>Relationship</th><th>Depends On</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="3" class="muted">No dependency edges declared in this SBOM.</td></tr>'}</tbody>
      </table>`;
      return;
    }

    if (state.tab === 'findings') {
      pager.style.display = 'none';
      const fRows = (s.findings || []).map((f) => `<tr>
        <td class="${f.severity === 'error' ? 'bad' : ''}">${esc(f.severity.toUpperCase())}</td>
        <td>${esc(f.category)}</td>
        <td><strong>${esc(f.component)}</strong></td>
        <td><code>${esc(f.version)}</code></td>
        <td>${esc(f.finding)}</td>
      </tr>`).join('');
      left.innerHTML = fRows
        ? `<table id="grid"><thead><tr><th>Severity</th><th>Category</th><th>Component</th><th>Version</th><th>Finding</th></tr></thead><tbody>${fRows}</tbody></table>`
        : '<p class="muted" style="padding:12px;">All license and supply-chain checks passed.</p>';
      return;
    }

    pager.style.display = 'flex';
    const body = state.rows.map((r) => {
      const sel = state.selected === r.index ? ' class="sel"' : '';
      const eBadge = r.errorCount ? `<span class="badge-mismatch">ERR (${r.errorCount})</span>` : '';
      const wBadge = r.warningCount ? `<span class="badge-muted">WARN (${r.warningCount})</span>` : '';
      const statusCls = r.status === 'error' ? 'bad' : (r.status === 'ok' ? 'ok' : '');
      return `<tr data-idx="${r.index}"${sel}>
        <td class="num">${r.index}</td>
        <td><strong>${esc(r.name)}</strong>${eBadge}${wBadge}</td>
        <td><code>${esc(r.version)}</code></td>
        <td class="${r.licenseCategory === 'copyleft' ? 'bad' : ''}"><code>${esc(r.license)}</code></td>
        <td><code>${esc(r.purl || '-')}</code></td>
        <td class="num">${r.hashCount}</td>
        <td class="num">${r.depCount}</td>
        <td class="${statusCls}">${esc(r.status.toUpperCase())}</td>
      </tr>`;
    }).join('');
    left.innerHTML = `<table id="grid">
      <thead><tr><th class="num">#</th><th>Component</th><th>Version</th><th>License</th><th>PURL</th><th class="num">Hashes</th><th class="num">Deps</th><th>Status</th></tr></thead>
      <tbody>${body || '<tr><td colspan="8" class="muted">No matching components.</td></tr>'}</tbody>
    </table>`;

    left.querySelectorAll('tbody tr[data-idx]').forEach((tr) => {
      tr.addEventListener('click', () => {
        const idx = Number(tr.dataset.idx);
        state.selected = idx;
        left.querySelectorAll('tbody tr').forEach((row) => row.classList.toggle('sel', Number(row.dataset.idx) === idx));
        post({ type: 'detail', index: idx });
      });
    });

    const pages = Math.max(1, Math.ceil(state.total / state.pageSize));
    document.getElementById('pageInfo').textContent = `Page ${state.page + 1} of ${pages} (${state.total} components)`;
    document.getElementById('prev').disabled = state.page <= 0;
    document.getElementById('next').disabled = (state.page + 1) * state.pageSize >= state.total;
  }

  function renderDetail(d) {
    const el = document.getElementById('detail');
    if (!d) {
      el.innerHTML = '<p class="muted">No component selected.</p>';
      return;
    }
    const pairs = [
      ['Component', d.name],
      ['Version', d.version],
      ['Type', d.type],
      ['License', `${d.license} (${d.licenseCategory})`],
      ['PURL', d.purl],
      ['Supplier', d.supplier],
      ['Scope', d.scope],
      ['Status', d.status.toUpperCase()],
    ];
    const rows = pairs.map(([k, v]) => `<tr><td><strong>${esc(k)}</strong></td><td><code>${esc(v)}</code></td></tr>`).join('');
    const fItems = (d.findings || []).map((f) => `<li class="${f.severity === 'error' ? 'bad' : ''}"><strong>[${esc(f.severity.toUpperCase())}] ${esc(f.category)}:</strong> ${esc(f.finding)}</li>`).join('');
    const hashRows = (d.hashes || []).map((h) => `<tr><td><strong>${esc(h.alg)}</strong></td><td><code>${esc(h.value)}</code></td></tr>`).join('');
    const depItems = (d.dependsOn || []).map((x) => `<li><code>${esc(x)}</code></li>`).join('');
    const revItems = (d.dependedBy || []).map((x) => `<li><code>${esc(x)}</code></li>`).join('');
    el.innerHTML = `
      <div class="dhead"><strong>${esc(d.name)}</strong><span class="muted">${esc(d.version)}</span></div>
      <table class="splits"><thead><tr><th>Field</th><th>Value</th></tr></thead><tbody>${rows}</tbody></table>
      ${fItems ? `<div class="attr-head"><strong>Findings (${d.findings.length})</strong></div><ul class="findings-list">${fItems}</ul>` : ''}
      <div class="attr-head"><strong>Checksums (${d.hashes ? d.hashes.length : 0})</strong></div>
      ${hashRows ? `<table class="splits"><thead><tr><th>Algorithm</th><th>Digest</th></tr></thead><tbody>${hashRows}</tbody></table>` : '<p class="muted">No hashes recorded.</p>'}
      <div class="attr-head"><strong>Depends On (${d.dependsOn ? d.dependsOn.length : 0})</strong></div>
      ${depItems ? `<ul class="findings-list">${depItems}</ul>` : '<p class="muted">None.</p>'}
      ${revItems ? `<div class="attr-head"><strong>Depended By (${d.dependedBy.length})</strong></div><ul class="findings-list">${revItems}</ul>` : ''}
    `;
  }

  window.addEventListener('message', (ev) => {
    const m = ev.data;
    if (!m || typeof m !== 'object') return;
    switch (m.type) {
      case 'init':
        if (m.error) {
          app.innerHTML = `<div class="error"><strong>Could not open ${esc(m.name)}</strong><p>${esc(m.error)}</p></div>`;
          return;
        }
        state.name = m.name;
        state.summary = m.summary;
        state.pageSize = m.pageSize || 100;
        state.page = 0;
        renderShell();
        loadPage();
        return;
      case 'pageResult':
        state.total = m.total;
        state.rows = m.rows || [];
        renderPane();
        if (state.rows.length && state.selected == null) {
          state.selected = state.rows[0].index;
          post({ type: 'detail', index: state.selected });
        }
        return;
      case 'filterResult':
        state.total = m.count;
        document.getElementById('hint').textContent = m.count < m.total ? `Showing ${m.count} of ${m.total} components.` : '';
        loadPage();
        return;
      case 'detailResult':
        renderDetail(m.detail);
        return;
      case 'zovoAlso': {
        const anchor = m.anchor && document.getElementById(m.anchor);
        if (anchor && m.html) {
          const old = document.querySelector('.zovo-also');
          if (old) old.remove();
          anchor.insertAdjacentHTML('afterend', m.html);
        }
        return;
      }
      case 'hint':
        if (document.getElementById('hint')) document.getElementById('hint').textContent = m.text || '';
        return;
      default:
    }
  });

  post({ type: 'ready' });
})();
