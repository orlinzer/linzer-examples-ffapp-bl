import type { RbacAction, WorkspaceRole } from '@ffapp/contracts';

const ROLE_WEIGHT: Record<WorkspaceRole, number> = {
  viewer: 1,
  member: 2,
  admin: 3,
  owner: 4,
};

const MIN_ROLE_FOR_ACTION: Record<Exclude<RbacAction, 'admin:access'>, WorkspaceRole> = {
  'workspace:read': 'viewer',
  'item:write': 'member',
  'member:invite': 'admin',
  'workspace:manage': 'owner',
};

/**
 * Pure domain RBAC + ABAC evaluator (FR-AUTH-003).
 */
export function evaluateRbacPermission(input: {
  isSystemAdmin: boolean;
  workspaceRole: WorkspaceRole | null;
  action: RbacAction;
  isResourceOwner?: boolean;
}): { allowed: boolean; role: string; reason?: string } {
  if (input.action === 'admin:access') {
    return input.isSystemAdmin
      ? { allowed: true, role: 'system_admin' }
      : { allowed: false, role: input.workspaceRole ?? 'none', reason: 'System admin privilege required.' };
  }

  if (input.isSystemAdmin) {
    return { allowed: true, role: 'system_admin' };
  }

  if (!input.workspaceRole) {
    return { allowed: false, role: 'none', reason: 'User is not a member of the workspace.' };
  }

  if (input.action === 'item:write' && input.isResourceOwner && ROLE_WEIGHT[input.workspaceRole] >= ROLE_WEIGHT.member) {
    return { allowed: true, role: input.workspaceRole };
  }

  const required = MIN_ROLE_FOR_ACTION[input.action];
  if (ROLE_WEIGHT[input.workspaceRole] >= ROLE_WEIGHT[required]) {
    return { allowed: true, role: input.workspaceRole };
  }

  return {
    allowed: false,
    role: input.workspaceRole,
    reason: `Action '${input.action}' requires workspace role '${required}' or higher.`,
  };
}
