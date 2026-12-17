'use strict';

const ROLE_LEVEL = Object.freeze({
  viewer: 1,
  member: 2,
  admin: 3,
  owner: 4,
});

function getWorkspaceRole(store, userId, orgId) {
  if (!userId || !orgId) {
    return null;
  }
  return store.getMembershipRole(orgId, userId);
}

function isWorkspaceMember(store, userId, orgId) {
  const role = getWorkspaceRole(store, userId, orgId);
  return role !== null && ROLE_LEVEL[role] >= ROLE_LEVEL.member;
}

function canAdminWorkspace(store, userId, orgId) {
  const role = getWorkspaceRole(store, userId, orgId);
  return role !== null && ROLE_LEVEL[role] >= ROLE_LEVEL.admin;
}

function canTransferProject(store, userId, sourceOrgId, targetOrgId) {
  return (
    canAdminWorkspace(store, userId, sourceOrgId) &&
    canAdminWorkspace(store, userId, targetOrgId)
  );
}

module.exports = {
  ROLE_LEVEL,
  getWorkspaceRole,
  isWorkspaceMember,
  canAdminWorkspace,
  canTransferProject,
};
