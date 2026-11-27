'use strict';
module.exports = {
  prefix: 'zovoOpaview',
  triesKey: 'zovoOpaview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditPolicyConfig', title: 'Audit OPA Rego & Trivy policy security', command: 'zovoOpaview.auditPolicyConfig' },
    { id: 'diffPolicyConfigs', title: 'Compare two OPA Rego or Trivy policies', command: 'zovoOpaview.diffPolicyConfigs' },
    { id: 'exportPolicyInventory', title: 'Export OPA Rego & Trivy policy inventory', command: 'zovoOpaview.exportPolicyInventory' },
  ],
};
