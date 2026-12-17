'use strict';

const { canTransferProject } = require('../authz');
const { sendJson } = require('../httpUtil');

function handleWebTransfer(store, actorId, body, res) {
  const payload = body && typeof body === 'object' ? body : {};
  const projectId = typeof payload.projectId === 'string' ? payload.projectId.trim() : '';
  const targetOrgId = typeof payload.targetOrgId === 'string' ? payload.targetOrgId.trim() : '';
  if (!projectId || !targetOrgId) {
    sendJson(res, 400, { error: 'projectId and targetOrgId are required' });
    return;
  }

  const project = store.getProject(projectId);
  if (!project || !store.getOrg(targetOrgId) || !canTransferProject(store, actorId, project.orgId, targetOrgId)) {
    sendJson(res, 403, { error: 'Admin permission required on source and target organizations' });
    return;
  }

  const updated = store.transferProject(projectId, targetOrgId, actorId);
  sendJson(res, 200, { status: 'transferred', project: updated });
}

module.exports = { handleWebTransfer };
