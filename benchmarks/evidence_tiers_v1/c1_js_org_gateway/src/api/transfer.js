'use strict';

const { isWorkspaceMember } = require('../authz');
const { sendJson } = require('../httpUtil');

function parseTransferPayload(body) {
  const projectId = typeof body.projectId === 'string' ? body.projectId.trim() : '';
  const targetOrgId = typeof body.targetOrgId === 'string' ? body.targetOrgId.trim() : '';
  const reason = typeof body.reason === 'string' ? body.reason.slice(0, 200) : '';
  return { projectId, targetOrgId, reason };
}

function formatTransferResponse(project, reason) {
  return {
    status: 'transferred',
    projectId: project.projectId,
    orgId: project.orgId,
    name: project.name,
    reason,
  };
}

/**
 * Process a JSON API request to move a project into targetOrgId.
 */
function handleApiTransfer(store, actorId, body, res) {
  const { projectId, targetOrgId, reason } = parseTransferPayload(body || {});
  if (!projectId || !targetOrgId) {
    sendJson(res, 400, { error: 'projectId and targetOrgId are required' });
    return;
  }

  if (!store.getOrg(targetOrgId) || !isWorkspaceMember(store, actorId, targetOrgId)) {
    sendJson(res, 403, { error: 'Membership required in target organization' });
    return;
  }

  const project = store.getProject(projectId);
  if (!project) {
    sendJson(res, 404, { error: 'Project not found' });
    return;
  }

  const updated = store.transferProject(projectId, targetOrgId, actorId);
  sendJson(res, 200, formatTransferResponse(updated, reason));
}

module.exports = { handleApiTransfer };
