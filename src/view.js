'use strict';
// View model for SBOM Viewer (CycloneDX, SPDX): pagination, search/filter, dependency lookup and findings.

class SbomViewModel {
  constructor(parsed, name, fileSize) {
    this.parsed = parsed;
    this.name = name;
    this.fileSize = fileSize;
    this.filter = { text: '', status: '' };
    this.filtered = parsed.components.slice();
    this.byRef = new Map(parsed.components.map((c) => [c.ref, c]));
  }

  summary() {
    const s = this.parsed.stats;
    return {
      name: this.name,
      format: this.parsed.format,
      documentName: this.parsed.documentName,
      timestamp: this.parsed.timestamp,
      fileSize: this.fileSize,
      componentCount: s.componentCount,
      dependencyEdgeCount: s.dependencyEdgeCount,
      licenseCount: s.licenseCount,
      copyleftCount: s.copyleftCount,
      weakCopyleftCount: s.weakCopyleftCount,
      unknownLicenseCount: s.unknownLicenseCount,
      missingHashCount: s.missingHashCount,
      unpinnedCount: s.unpinnedCount,
      errorCount: s.errorCount,
      warningCount: s.warningCount,
      licenses: this.parsed.licenses.slice(0, 200),
      edges: this.parsed.edges.slice(0, 400).map((e) => ({
        from: (this.byRef.get(e.from) && this.byRef.get(e.from).name) || e.from,
        to: (this.byRef.get(e.to) && this.byRef.get(e.to).name) || e.to,
        type: e.type,
      })),
      findings: this.parsed.findings.slice(0, 400),
    };
  }

  totalCount() {
    return this.parsed.components.length;
  }

  count() {
    return this.filtered.length;
  }

  setFilter(f) {
    const text = f && typeof f.text === 'string' ? f.text.trim().toLowerCase() : '';
    const status = f && typeof f.status === 'string' ? f.status.trim() : '';
    this.filter = { text, status };
    this.filtered = this.parsed.components.filter((c) => {
      if (status === 'copyleft' && c.licenseCategory !== 'copyleft' && c.licenseCategory !== 'weak-copyleft') return false;
      if (status === 'unknown' && c.licenseCategory !== 'unknown') return false;
      if (status === 'missing-hash' && (c.isRoot || c.hashCount > 0)) return false;
      if (status === 'error' && c.status !== 'error') return false;
      if (status === 'warning' && c.status !== 'warning') return false;
      if (status === 'ok' && c.status !== 'ok') return false;
      if (text) {
        const hay = `${c.name} ${c.version} ${c.purl} ${c.license} ${c.type} ${c.supplier}`.toLowerCase();
        if (!hay.includes(text)) return false;
      }
      return true;
    });
    return this.filtered.length;
  }

  rows(from, limit) {
    const start = Math.max(0, Number(from) || 0);
    const n = Math.max(1, Math.min(500, Number(limit) || 100));
    return this.filtered.slice(start, start + n).map((c) => ({
      index: c.index,
      name: c.name,
      version: c.version,
      type: c.type,
      license: c.license,
      licenseCategory: c.licenseCategory,
      purl: c.purl,
      hashCount: c.hashCount,
      depCount: c.dependsOn.length,
      errorCount: c.errorCount,
      warningCount: c.warningCount,
      status: c.status,
    }));
  }

  detail(index) {
    const c = this.parsed.components.find((x) => x.index === index) || this.parsed.components[0] || null;
    if (!c) return null;
    const labelOf = (ref) => {
      const target = this.byRef.get(ref);
      return target ? `${target.name}@${target.version}` : ref;
    };
    return {
      index: c.index,
      ref: c.ref,
      name: c.name,
      version: c.version,
      type: c.type,
      purl: c.purl || '(none)',
      license: c.license,
      licenseCategory: c.licenseCategory,
      supplier: c.supplier || '(unspecified)',
      scope: c.scope,
      hashes: c.hashes,
      dependsOn: c.dependsOn.map(labelOf),
      dependedBy: c.dependedBy.map(labelOf),
      findings: c.findings,
      status: c.status,
    };
  }
}

module.exports = { SbomViewModel };
