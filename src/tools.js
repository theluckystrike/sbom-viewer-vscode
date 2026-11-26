'use strict';
// Pro tools for SBOM Viewer (CycloneDX, SPDX):
//   1. auditLicenses: Offline Markdown license-compliance & risk audit across one SBOM file or a folder.
//   2. diffSboms: Two-SBOM component and license diff in Markdown.
//   3. exportComplianceCsv: Non-destructive CSV + Markdown component & license inventory export.
const vscode = require('vscode');
const fs = require('fs');
const path = require('path');
const {
  parseSbomFile,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildComplianceCsv,
  buildComplianceMarkdown,
} = require('./sbom');

const SBOM_FILE_RE = /(^(bom|sbom)\.json$|\.(cdx|spdx|sbom)\.json$)/i;
const SBOM_FILTERS = { 'SBOM JSON Files': ['json'] };

function uniquePath(targetPath) {
  if (!fs.existsSync(targetPath)) return targetPath;
  const dir = path.dirname(targetPath);
  const ext = path.extname(targetPath);
  const base = path.basename(targetPath, ext);
  for (let i = 1; i < 10000; i += 1) {
    const cand = path.join(dir, `${base}-${i}${ext}`);
    if (!fs.existsSync(cand)) return cand;
  }
  return path.join(dir, `${base}-${Date.now()}${ext}`);
}

async function resolveTargetUri(uri, provider, openLabel = 'Select CycloneDX or SPDX SBOM file') {
  if (uri && uri.scheme) return uri;
  if (provider && provider.active && provider.active.uri) return provider.active.uri;
  const ed = vscode.window.activeTextEditor;
  if (ed && ed.document && /\.json$/i.test(path.basename(ed.document.uri.fsPath || ed.document.uri.path))) {
    return ed.document.uri;
  }
  const picked = await vscode.window.showOpenDialog({
    canSelectMany: false,
    filters: SBOM_FILTERS,
    openLabel,
  });
  return picked && picked[0] ? picked[0] : null;
}

function listSbomFilesInDir(dirPath, maxDepth = 4) {
  const out = [];
  function walk(dir, depth) {
    if (depth > maxDepth) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
    for (const e of entries) {
      if (e.name === 'node_modules' || e.name === '.git') continue;
      const full = path.join(dir, e.name);
      if (e.isFile() && SBOM_FILE_RE.test(e.name)) out.push(full);
      else if (e.isDirectory() && depth < maxDepth) walk(full, depth + 1);
    }
  }
  walk(dirPath, 0);
  return out.sort();
}

function createTools({ provider, pro, reach }) {
  async function auditLicenses(uri, opts = {}) {
    if (!(await pro.allowed('auditLicenses', opts))) return undefined;
    const target = await resolveTargetUri(uri, provider);
    if (!target) return undefined;

    const targetPath = target.fsPath;
    const isDir = target.scheme === 'file' && fs.existsSync(targetPath) && fs.statSync(targetPath).isDirectory();
    const files = isDir ? listSbomFilesInDir(targetPath) : [targetPath];
    if (!files.length) {
      vscode.window.showInformationMessage('No CycloneDX or SPDX SBOM files were found in this folder.');
      return undefined;
    }

    const entries = [];
    for (const f of files) {
      const buf = f === targetPath && target.scheme !== 'file'
        ? Buffer.from(await vscode.workspace.fs.readFile(target))
        : fs.readFileSync(f);
      entries.push({ fileName: path.basename(f), parsed: parseSbomFile(buf, path.basename(f)) });
    }
    const md = buildAuditMarkdown(entries);
    const doc = await vscode.workspace.openTextDocument({ content: md, language: 'markdown' });
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('auditLicenses');
    if (reach) reach.refresh();
    return { files: files.length, markdown: md };
  }

  async function diffSboms(uri, opts = {}) {
    if (!(await pro.allowed('diffSboms', opts))) return undefined;
    const left = await resolveTargetUri(uri, provider, 'Select baseline SBOM file');
    if (!left) return undefined;

    let right = opts.compareUri || null;
    if (!right) {
      const picked = await vscode.window.showOpenDialog({
        canSelectMany: false,
        filters: SBOM_FILTERS,
        openLabel: 'Select second SBOM file to compare',
      });
      right = picked && picked[0] ? picked[0] : null;
    }
    if (!right) return undefined;

    const leftBuf = Buffer.from(await vscode.workspace.fs.readFile(left));
    const rightBuf = Buffer.from(await vscode.workspace.fs.readFile(right));
    const leftName = path.basename(left.fsPath || left.path);
    const rightName = path.basename(right.fsPath || right.path);
    const md = buildDiffMarkdown(
      leftName,
      parseSbomFile(leftBuf, leftName),
      rightName,
      parseSbomFile(rightBuf, rightName),
    );
    const doc = await vscode.workspace.openTextDocument({ content: md, language: 'markdown' });
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('diffSboms');
    if (reach) reach.refresh();
    return { markdown: md };
  }

  async function exportComplianceCsv(uri, opts = {}) {
    if (!(await pro.allowed('exportComplianceCsv', opts))) return undefined;
    const target = await resolveTargetUri(uri, provider);
    if (!target) return undefined;

    const targetPath = target.fsPath;
    const bytes = await vscode.workspace.fs.readFile(target);
    const baseName = path.basename(targetPath);
    const parsed = parseSbomFile(Buffer.from(bytes), baseName);
    const stemRaw = baseName.replace(/\.(cdx|spdx|sbom)?\.json$/i, '').replace(/\.json$/i, '') || 'sbom';
    const defaultOut = uniquePath(path.join(path.dirname(targetPath), `${stemRaw}.compliance.csv`));
    const saveUri = opts.outPath
      ? vscode.Uri.file(uniquePath(opts.outPath))
      : await vscode.window.showSaveDialog({
        defaultUri: vscode.Uri.file(defaultOut),
        filters: { 'CSV Compliance Inventory': ['csv'] },
        saveLabel: 'Save SBOM compliance inventory',
      });
    if (!saveUri) return undefined;

    const csvPath = uniquePath(saveUri.fsPath);
    const dir = path.dirname(csvPath);
    const stem = path.basename(csvPath, '.csv').replace(/\.compliance$/i, '');
    const mdPath = uniquePath(path.join(dir, `${stem}.compliance.md`));

    fs.writeFileSync(csvPath, buildComplianceCsv(parsed), 'utf8');
    fs.writeFileSync(mdPath, buildComplianceMarkdown(parsed, baseName), 'utf8');

    const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(mdPath));
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('exportComplianceCsv');
    if (reach) reach.refresh();
    return { files: [csvPath, mdPath], components: parsed.stats.componentCount };
  }

  return { auditLicenses, diffSboms, exportComplianceCsv };
}

module.exports = { createTools, uniquePath, listSbomFilesInDir };
