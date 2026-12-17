'use strict';

const MAX_AUDIT_ENTRIES = 1000;

class WorkspaceStore {
  constructor() {
    this.orgs = new Map();
    this.projects = new Map();
    this.auditLog = [];
  }

  createOrg(orgId, displayName, members) {
    const memberMap = new Map(Object.entries(members || {}));
    this.orgs.set(orgId, { orgId, displayName, members: memberMap });
  }

  createProject(projectId, orgId, name) {
    if (!this.orgs.has(orgId)) {
      throw new Error('Unknown organization: ' + orgId);
    }
    this.projects.set(projectId, { projectId, orgId, name, archived: false });
  }

  getOrg(orgId) {
    return this.orgs.get(orgId) || null;
  }

  getProject(projectId) {
    return this.projects.get(projectId) || null;
  }

  getMembershipRole(orgId, userId) {
    const org = this.orgs.get(orgId);
    if (!org) {
      return null;
    }
    return org.members.get(userId) || null;
  }

  transferProject(projectId, targetOrgId, actorId) {
    const project = this.projects.get(projectId);
    if (!project) {
      throw new Error('Project not found');
    }
    if (!this.orgs.has(targetOrgId)) {
      throw new Error('Target organization not found');
    }
    const previousOrgId = project.orgId;
    project.orgId = targetOrgId;
    this.auditLog.push({
      action: 'project.transfer',
      projectId,
      fromOrgId: previousOrgId,
      toOrgId: targetOrgId,
      actorId,
      timestamp: Date.now(),
    });
    if (this.auditLog.length > MAX_AUDIT_ENTRIES) {
      this.auditLog.splice(0, this.auditLog.length - MAX_AUDIT_ENTRIES);
    }
    return { ...project };
  }
}

module.exports = { WorkspaceStore };
