'use strict';
// Offline CycloneDX & SPDX SBOM parser, dependency tree, license breakdown, supply-chain findings and Pro report builders.

const STRONG_COPYLEFT_RE = /\b(AGPL|GPL|SSPL|EUPL|OSL|CPAL|QPL|RPL|SLEEPYCAT)/i;
const WEAK_COPYLEFT_RE = /\b(LGPL|MPL|EPL|CDDL|CPL|IPL|CC-BY-SA)/i;
const PERMISSIVE_RE = /\b(MIT|Apache-2\.0|BSD|ISC|0BSD|Unlicense|CC0|Zlib|BSL-1\.0|Artistic|Python-2\.0|PSF|WTFPL|BlueOak)/i;
const UNPINNED_RE = /(^$|^latest$|^main$|^master$|^head$|^next$|[*xX]|^[~^><=])/i;

function classifyLicense(expr) {
  const s = String(expr || '').trim();
  if (!s || /^(NOASSERTION|NONE|UNKNOWN)$/i.test(s)) return 'unknown';
  if (STRONG_COPYLEFT_RE.test(s)) return 'copyleft';
  if (WEAK_COPYLEFT_RE.test(s)) return 'weak-copyleft';
  if (PERMISSIVE_RE.test(s)) return 'permissive';
  return 'other';
}

function isUnpinnedVersion(ver) {
  const s = String(ver || '').trim();
  if (!s) return true;
  return UNPINNED_RE.test(s);
}

function extractCdxLicense(comp) {
  const list = Array.isArray(comp.licenses) ? comp.licenses : [];
  const parts = [];
  for (const item of list) {
    if (!item || typeof item !== 'object') continue;
    if (item.expression) parts.push(String(item.expression).trim());
    else if (item.license) {
      const id = item.license.id || item.license.name;
      if (id) parts.push(String(id).trim());
    }
  }
  return parts.length ? [...new Set(parts)].join(' OR ') : 'UNKNOWN';
}

function extractCdxHashes(comp) {
  const list = Array.isArray(comp.hashes) ? comp.hashes : [];
  return list
    .filter((h) => h && h.alg && h.content)
    .map((h) => ({ alg: String(h.alg), value: String(h.content) }));
}

function extractSpdxHashes(pkg) {
  const list = Array.isArray(pkg.checksums) ? pkg.checksums : [];
  return list
    .filter((h) => h && h.algorithm && h.checksumValue)
    .map((h) => ({ alg: String(h.algorithm), value: String(h.checksumValue) }));
}

function extractSpdxPurl(pkg) {
  const refs = Array.isArray(pkg.externalRefs) ? pkg.externalRefs : [];
  for (const r of refs) {
    if (r && r.referenceType === 'purl' && r.referenceLocator) return String(r.referenceLocator).trim();
  }
  return '';
}

function parseCycloneDx(data) {
  const specVersion = String(data.specVersion || 'unknown');
  const serialNumber = String(data.serialNumber || '');
  const meta = data.metadata || {};
  const timestamp = String(meta.timestamp || '');
  const rootComp = meta.component || null;
  const rawComps = Array.isArray(data.components) ? data.components : [];

  const byRef = new Map();
  const components = [];

  const addComp = (c, isRoot) => {
    const name = String(c.name || '(unnamed)');
    const group = c.group ? String(c.group) : '';
    const fullName = group ? `${group}/${name}` : name;
    const version = String(c.version || '').trim();
    const ref = String(c['bom-ref'] || c.purl || `${fullName}@${version || 'unversioned'}`);
    const license = extractCdxLicense(c);
    const licenseCategory = classifyLicense(license);
    const hashes = extractCdxHashes(c);
    const purl = String(c.purl || '').trim();
    const type = String(c.type || 'library');
    const supplier = (c.supplier && c.supplier.name) ? String(c.supplier.name) : (c.publisher ? String(c.publisher) : '');
    const scope = String(c.scope || (isRoot ? 'root' : 'required'));
    const entry = {
      index: components.length + 1,
      ref,
      name: fullName,
      version: version || '(unpinned)',
      rawVersion: version,
      type,
      purl,
      license,
      licenseCategory,
      hashes,
      hashCount: hashes.length,
      supplier,
      scope,
      isRoot: !!isRoot,
      dependsOn: [],
      dependedBy: [],
      findings: [],
      errorCount: 0,
      warningCount: 0,
      status: 'ok',
    };
    components.push(entry);
    byRef.set(ref, entry);
  };

  if (rootComp && rootComp.name) addComp(rootComp, true);
  for (const c of rawComps) {
    if (c && typeof c === 'object') addComp(c, false);
  }

  const rawDeps = Array.isArray(data.dependencies) ? data.dependencies : [];
  const edges = [];
  for (const d of rawDeps) {
    if (!d || !d.ref) continue;
    const fromRef = String(d.ref);
    const list = Array.isArray(d.dependsOn) ? d.dependsOn : [];
    const fromComp = byRef.get(fromRef);
    for (const to of list) {
      const toRef = String(to);
      edges.push({ from: fromRef, to: toRef, type: 'DEPENDS_ON' });
      if (fromComp && !fromComp.dependsOn.includes(toRef)) fromComp.dependsOn.push(toRef);
      const toComp = byRef.get(toRef);
      if (toComp && !toComp.dependedBy.includes(fromRef)) toComp.dependedBy.push(fromRef);
    }
  }

  return {
    format: `CycloneDX ${specVersion}`,
    specKind: 'cyclonedx',
    specVersion,
    documentName: rootComp && rootComp.name ? String(rootComp.name) : serialNumber || 'CycloneDX BOM',
    timestamp,
    components,
    edges,
  };
}

function parseSpdx(data) {
  const specVersion = String(data.spdxVersion || 'SPDX-2.3');
  const docName = String(data.name || 'SPDX Document');
  const timestamp = (data.creationInfo && data.creationInfo.created) ? String(data.creationInfo.created) : '';
  const rawPkgs = Array.isArray(data.packages) ? data.packages : [];

  const byRef = new Map();
  const components = [];
  for (const p of rawPkgs) {
    if (!p || typeof p !== 'object') continue;
    const name = String(p.name || '(unnamed)');
    const version = String(p.versionInfo || '').trim();
    const ref = String(p.SPDXID || `${name}@${version || 'unversioned'}`);
    const rawLic = p.licenseConcluded && !/^(NOASSERTION|NONE)$/i.test(String(p.licenseConcluded))
      ? String(p.licenseConcluded)
      : (p.licenseDeclared ? String(p.licenseDeclared) : 'NOASSERTION');
    const license = rawLic.trim() || 'NOASSERTION';
    const licenseCategory = classifyLicense(license);
    const hashes = extractSpdxHashes(p);
    const purl = extractSpdxPurl(p);
    const type = String(p.primaryPackagePurpose || 'LIBRARY').toLowerCase();
    const supplier = String(p.supplier || p.originator || '').replace(/^Organization:\s*/i, '');
    const entry = {
      index: components.length + 1,
      ref,
      name,
      version: version || '(unpinned)',
      rawVersion: version,
      type,
      purl,
      license,
      licenseCategory,
      hashes,
      hashCount: hashes.length,
      supplier,
      scope: 'required',
      isRoot: false,
      dependsOn: [],
      dependedBy: [],
      findings: [],
      errorCount: 0,
      warningCount: 0,
      status: 'ok',
    };
    components.push(entry);
    byRef.set(ref, entry);
  }

  const rawRels = Array.isArray(data.relationships) ? data.relationships : [];
  const edges = [];
  for (const r of rawRels) {
    if (!r || !r.spdxElementId || !r.relatedSpdxElement) continue;
    const relType = String(r.relationshipType || 'DEPENDS_ON');
    if (relType === 'DESCRIBES') {
      const target = byRef.get(String(r.relatedSpdxElement));
      if (target) target.isRoot = true;
      continue;
    }
    if (!/DEPENDS_ON|DEPENDENCY_OF|CONTAINS/i.test(relType)) continue;
    const fromRef = relType === 'DEPENDENCY_OF' ? String(r.relatedSpdxElement) : String(r.spdxElementId);
    const toRef = relType === 'DEPENDENCY_OF' ? String(r.spdxElementId) : String(r.relatedSpdxElement);
    edges.push({ from: fromRef, to: toRef, type: relType });
    const fromComp = byRef.get(fromRef);
    const toComp = byRef.get(toRef);
    if (fromComp && !fromComp.dependsOn.includes(toRef)) fromComp.dependsOn.push(toRef);
    if (toComp && !toComp.dependedBy.includes(fromRef)) toComp.dependedBy.push(fromRef);
  }

  return {
    format: specVersion,
    specKind: 'spdx',
    specVersion,
    documentName: docName,
    timestamp,
    components,
    edges,
  };
}

function parseSbomFile(buf, fileName = 'bom.json') {
  const text = Buffer.isBuffer(buf) ? buf.toString('utf8') : String(buf || '');
  let data;
  try {
    data = JSON.parse(text);
  } catch (e) {
    throw new Error(`Invalid JSON in ${fileName}: ${e.message}`);
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error(`${fileName} does not contain a CycloneDX or SPDX JSON object.`);
  }

  let base;
  if (data.bomFormat === 'CycloneDX' || (Array.isArray(data.components) && data.specVersion)) {
    base = parseCycloneDx(data);
  } else if (data.spdxVersion || Array.isArray(data.packages)) {
    base = parseSpdx(data);
  } else {
    throw new Error(`${fileName} is JSON, but neither CycloneDX (bomFormat/components) nor SPDX (spdxVersion/packages) fields were found.`);
  }

  const findings = [];
  const licenseMap = new Map();
  let copyleftCount = 0;
  let weakCopyleftCount = 0;
  let unknownLicenseCount = 0;
  let missingHashCount = 0;
  let unpinnedCount = 0;
  let missingPurlCount = 0;

  for (const c of base.components) {
    const licKey = c.license || 'UNKNOWN';
    if (!licenseMap.has(licKey)) {
      licenseMap.set(licKey, { license: licKey, category: c.licenseCategory, count: 0, components: [] });
    }
    const bucket = licenseMap.get(licKey);
    bucket.count += 1;
    bucket.components.push(c.name);

    const pushFinding = (severity, category, message) => {
      const f = { severity, category, component: c.name, version: c.version, finding: message };
      c.findings.push(f);
      findings.push(f);
      if (severity === 'error') c.errorCount += 1;
      else c.warningCount += 1;
    };

    if (c.licenseCategory === 'copyleft') {
      copyleftCount += 1;
      pushFinding('error', 'Strong Copyleft', `License "${c.license}" is strong copyleft and requires legal review before distribution.`);
    } else if (c.licenseCategory === 'weak-copyleft') {
      weakCopyleftCount += 1;
      pushFinding('warning', 'Weak Copyleft', `License "${c.license}" is weak copyleft; verify dynamic linking or notice obligations.`);
    } else if (c.licenseCategory === 'unknown') {
      unknownLicenseCount += 1;
      pushFinding('warning', 'Unknown License', `License is "${c.license}"; declare an SPDX license identifier.`);
    }

    if (!c.isRoot && c.hashCount === 0) {
      missingHashCount += 1;
      pushFinding('warning', 'Missing Hash', 'No cryptographic checksum (SHA-256/SHA-512) recorded for this component.');
    }

    if (!c.isRoot && isUnpinnedVersion(c.rawVersion)) {
      unpinnedCount += 1;
      pushFinding('error', 'Unpinned Version', `Version "${c.rawVersion || '(empty)'}" is missing or unpinned.`);
    }

    if (!c.isRoot && !c.purl) {
      missingPurlCount += 1;
      pushFinding('warning', 'Missing PURL', 'No Package URL (purl) recorded; vulnerability scanners may not match this package.');
    }

    c.status = c.errorCount > 0 ? 'error' : (c.warningCount > 0 ? 'warning' : 'ok');
  }

  const licenses = [...licenseMap.values()].sort((a, b) => b.count - a.count || a.license.localeCompare(b.license));
  const errorCount = findings.filter((f) => f.severity === 'error').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;

  return {
    ...base,
    fileName,
    licenses,
    findings,
    stats: {
      componentCount: base.components.length,
      dependencyEdgeCount: base.edges.length,
      licenseCount: licenses.length,
      copyleftCount,
      weakCopyleftCount,
      unknownLicenseCount,
      missingHashCount,
      unpinnedCount,
      missingPurlCount,
      errorCount,
      warningCount,
    },
  };
}

function buildAuditMarkdown(entries) {
  const lines = [
    '# SBOM License & Supply-Chain Audit',
    '',
    `Scanned **${entries.length}** SBOM file${entries.length === 1 ? '' : 's'} offline.`,
    '',
    '| File | Format | Components | Copyleft | Unknown License | Missing Hash | Unpinned | Errors | Warnings |',
    '| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |',
  ];
  for (const e of entries) {
    const s = e.parsed.stats;
    lines.push(`| ${e.fileName} | ${e.parsed.format} | ${s.componentCount} | ${s.copyleftCount} | ${s.unknownLicenseCount} | ${s.missingHashCount} | ${s.unpinnedCount} | ${s.errorCount} | ${s.warningCount} |`);
  }
  for (const e of entries) {
    lines.push('', `## ${e.fileName} (${e.parsed.format})`, '');
    if (!e.parsed.findings.length) {
      lines.push('No license or supply-chain findings.');
      continue;
    }
    lines.push('| Severity | Category | Component | Version | Finding |', '| --- | --- | --- | --- | --- |');
    for (const f of e.parsed.findings) {
      lines.push(`| ${f.severity.toUpperCase()} | ${f.category} | ${f.component} | ${f.version} | ${f.finding} |`);
    }
  }
  lines.push('');
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const toMap = (p) => {
    const m = new Map();
    for (const c of p.components) {
      const k = c.name.toLowerCase();
      if (!m.has(k)) m.set(k, c);
    }
    return m;
  };
  const lm = toMap(leftParsed);
  const rm = toMap(rightParsed);
  const added = [];
  const removed = [];
  const changed = [];

  for (const [k, rc] of rm.entries()) {
    if (!lm.has(k)) added.push(rc);
    else {
      const lc = lm.get(k);
      if (lc.version !== rc.version || lc.license !== rc.license || lc.hashCount !== rc.hashCount) {
        changed.push({ name: rc.name, left: lc, right: rc });
      }
    }
  }
  for (const [k, lc] of lm.entries()) {
    if (!rm.has(k)) removed.push(lc);
  }

  const lines = [
    '# SBOM Comparison Report',
    '',
    `- **Baseline:** \`${leftName}\` (${leftParsed.format}, ${leftParsed.stats.componentCount} components)`,
    `- **Target:** \`${rightName}\` (${rightParsed.format}, ${rightParsed.stats.componentCount} components)`,
    `- **Summary:** +${added.length} added, -${removed.length} removed, ~${changed.length} changed`,
    '',
  ];

  lines.push('## Added Components', '');
  if (!added.length) lines.push('None.', '');
  else {
    lines.push('| Component | Version | License | PURL |', '| --- | --- | --- | --- |');
    for (const c of added) lines.push(`| ${c.name} | ${c.version} | ${c.license} | \`${c.purl || '-'}\` |`);
    lines.push('');
  }

  lines.push('## Removed Components', '');
  if (!removed.length) lines.push('None.', '');
  else {
    lines.push('| Component | Version | License | PURL |', '| --- | --- | --- | --- |');
    for (const c of removed) lines.push(`| ${c.name} | ${c.version} | ${c.license} | \`${c.purl || '-'}\` |`);
    lines.push('');
  }

  lines.push('## Version or License Changes', '');
  if (!changed.length) lines.push('None.', '');
  else {
    lines.push('| Component | Baseline Version | Target Version | Baseline License | Target License |', '| --- | --- | --- | --- | --- |');
    for (const ch of changed) {
      lines.push(`| ${ch.name} | ${ch.left.version} | ${ch.right.version} | ${ch.left.license} | ${ch.right.license} |`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildComplianceCsv(parsed) {
  const header = ['Index', 'Name', 'Version', 'Type', 'License', 'LicenseCategory', 'PURL', 'HashCount', 'DirectDeps', 'Status'];
  const rows = [header.map(csvCell).join(',')];
  for (const c of parsed.components) {
    rows.push([
      c.index, c.name, c.version, c.type, c.license, c.licenseCategory,
      c.purl, c.hashCount, c.dependsOn.length, c.status,
    ].map(csvCell).join(','));
  }
  return `${rows.join('\n')}\n`;
}

function buildComplianceMarkdown(parsed, fileName) {
  const s = parsed.stats;
  const lines = [
    `# SBOM Compliance Inventory: ${fileName}`,
    '',
    `- **Format:** ${parsed.format}`,
    `- **Components:** ${s.componentCount}`,
    `- **Unique Licenses:** ${s.licenseCount}`,
    `- **Strong Copyleft:** ${s.copyleftCount} · **Unknown Licenses:** ${s.unknownLicenseCount} · **Missing Hashes:** ${s.missingHashCount} · **Unpinned:** ${s.unpinnedCount}`,
    '',
    '## License Breakdown',
    '',
    '| License | Category | Count |',
    '| --- | --- | ---: |',
  ];
  for (const l of parsed.licenses) {
    lines.push(`| ${l.license} | ${l.category} | ${l.count} |`);
  }
  lines.push('', '## Component Inventory', '', '| # | Component | Version | License | Hashes | Status |', '| ---: | --- | --- | --- | ---: | --- |');
  for (const c of parsed.components) {
    lines.push(`| ${c.index} | ${c.name} | ${c.version} | ${c.license} | ${c.hashCount} | ${c.status.toUpperCase()} |`);
  }
  lines.push('');
  return lines.join('\n');
}

module.exports = {
  classifyLicense,
  isUnpinnedVersion,
  parseSbomFile,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildComplianceCsv,
  buildComplianceMarkdown,
};
