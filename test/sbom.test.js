'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  classifyLicense,
  isUnpinnedVersion,
  parseSbomFile,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildComplianceCsv,
  buildComplianceMarkdown,
} = require('../src/sbom');
const { SbomViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

test('classifies permissive, weak copyleft, strong copyleft and unknown licenses', () => {
  assert.equal(classifyLicense('MIT'), 'permissive');
  assert.equal(classifyLicense('Apache-2.0'), 'permissive');
  assert.equal(classifyLicense('MPL-2.0'), 'weak-copyleft');
  assert.equal(classifyLicense('GPL-3.0-only'), 'copyleft');
  assert.equal(classifyLicense('AGPL-3.0-or-later'), 'copyleft');
  assert.equal(classifyLicense('NOASSERTION'), 'unknown');
  assert.equal(classifyLicense(''), 'unknown');
});

test('detects pinned vs unpinned versions', () => {
  assert.equal(isUnpinnedVersion('4.21.1'), false);
  assert.equal(isUnpinnedVersion('latest'), true);
  assert.equal(isUnpinnedVersion('^1.2.3'), true);
  assert.equal(isUnpinnedVersion(''), true);
});

test('parses sample CycloneDX release.cdx.json with copyleft, unpinned and missing hash findings', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'release.cdx.json'));
  const parsed = parseSbomFile(buf, 'release.cdx.json');
  assert.equal(parsed.specKind, 'cyclonedx');
  assert.equal(parsed.stats.componentCount, 8);
  assert.equal(parsed.stats.dependencyEdgeCount, 7);
  assert.equal(parsed.stats.copyleftCount, 1);
  assert.equal(parsed.stats.weakCopyleftCount, 1);
  assert.equal(parsed.stats.unknownLicenseCount, 1);
  assert.equal(parsed.stats.unpinnedCount, 1);
  assert.equal(parsed.stats.missingHashCount, 2);
});

test('parses SPDX 2.3 JSON with relationships and PURLs', () => {
  const spdx = {
    spdxVersion: 'SPDX-2.3',
    name: 'sample-app',
    packages: [
      {
        SPDXID: 'SPDXRef-App',
        name: 'sample-app',
        versionInfo: '1.0.0',
        licenseConcluded: 'MIT',
        externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:pypi/sample-app@1.0.0' }],
      },
      {
        SPDXID: 'SPDXRef-Requests',
        name: 'requests',
        versionInfo: '2.32.3',
        licenseConcluded: 'Apache-2.0',
        checksums: [{ algorithm: 'SHA256', checksumValue: 'deadbeef' }],
        externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:pypi/requests@2.32.3' }],
      },
    ],
    relationships: [
      { spdxElementId: 'SPDXRef-DOCUMENT', relationshipType: 'DESCRIBES', relatedSpdxElement: 'SPDXRef-App' },
      { spdxElementId: 'SPDXRef-App', relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-Requests' },
    ],
  };
  const parsed = parseSbomFile(JSON.stringify(spdx), 'app.spdx.json');
  assert.equal(parsed.specKind, 'spdx');
  assert.equal(parsed.stats.componentCount, 2);
  assert.equal(parsed.stats.dependencyEdgeCount, 1);
  assert.equal(parsed.stats.errorCount, 0);
});

test('rejects invalid JSON and non-SBOM JSON cleanly', () => {
  assert.throws(() => parseSbomFile('{not json', 'bad.json'), /Invalid JSON/);
  assert.throws(() => parseSbomFile('{"hello":"world"}', 'plain.json'), /neither CycloneDX/);
});

test('SbomViewModel filters by text, copyleft and missing-hash', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'release.cdx.json'));
  const parsed = parseSbomFile(buf, 'release.cdx.json');
  const vm = new SbomViewModel(parsed, 'release.cdx.json', buf.length);
  assert.equal(vm.totalCount(), 8);
  assert.equal(vm.setFilter({ text: 'express', status: '' }), 1);
  assert.equal(vm.setFilter({ text: '', status: 'copyleft' }), 2);
  assert.equal(vm.setFilter({ text: '', status: 'missing-hash' }), 2);
  const det = vm.detail(1);
  assert.equal(det.name, 'acme/billing-api');
  assert.equal(det.dependsOn.length, 6);
});

test('Pro report builders produce audit, diff, CSV and compliance Markdown', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'release.cdx.json'));
  const left = parseSbomFile(buf, 'v1.cdx.json');
  const rightObj = JSON.parse(buf.toString('utf8'));
  rightObj.components[0].version = '4.21.2';
  rightObj.components.push({
    type: 'library',
    'bom-ref': 'pkg:npm/chalk@5.3.0',
    name: 'chalk',
    version: '5.3.0',
    purl: 'pkg:npm/chalk@5.3.0',
    licenses: [{ license: { id: 'MIT' } }],
  });
  const right = parseSbomFile(JSON.stringify(rightObj), 'v2.cdx.json');

  const audit = buildAuditMarkdown([{ fileName: 'v1.cdx.json', parsed: left }]);
  assert.match(audit, /SBOM License & Supply-Chain Audit/);
  assert.match(audit, /GPL-3\.0-only/);

  const diff = buildDiffMarkdown('v1.cdx.json', left, 'v2.cdx.json', right);
  assert.match(diff, /chalk/);
  assert.match(diff, /4\.21\.2/);

  const csv = buildComplianceCsv(left);
  assert.match(csv, /^Index,Name,Version,Type,License/);
  const md = buildComplianceMarkdown(left, 'v1.cdx.json');
  assert.match(md, /License Breakdown/);
});

test('editorHtml emits strict CSP with nonce', () => {
  const html = editorHtml({ cspSource: 'vscode-resource:', script: 'v.js', styleUri: 'v.css', title: 'bom.json', nonce: 'abc123' });
  assert.match(html, /default-src 'none'/);
  assert.match(html, /nonce-abc123/);
  assert.match(csp('vscode-resource:', 'n1'), /script-src 'nonce-n1'/);
});
