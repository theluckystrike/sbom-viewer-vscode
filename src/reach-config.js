'use strict';
module.exports = {
  prefix: 'zovoSbom',
  triesKey: 'zovoSbom.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditLicenses', title: 'Audit SBOM licenses and supply-chain risks', command: 'zovoSbom.auditLicenses' },
    { id: 'diffSboms', title: 'Compare two SBOM files', command: 'zovoSbom.diffSboms' },
    { id: 'exportComplianceCsv', title: 'Export SBOM inventory to CSV and Markdown', command: 'zovoSbom.exportComplianceCsv' },
  ],
};
