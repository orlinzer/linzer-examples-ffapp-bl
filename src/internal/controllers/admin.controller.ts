import { Controller, Get, Headers, Inject } from '@nestjs/common';
import { WorkspaceService } from '../../adapters/workspace/workspace.service';

@Controller('internal/v1/admin')
export class AdminInternalController {
  constructor(@Inject(WorkspaceService) private readonly wsService: WorkspaceService) {}

  @Get('users')
  listUsers(@Headers('x-auth-is-admin') admin?: string) {
    return this.wsService.adminListUsers(admin === 'true');
  }

  @Get('workspaces')
  listWorkspaces(@Headers('x-auth-is-admin') admin?: string) {
    return this.wsService.adminListWorkspaces(admin === 'true');
  }

  @Get('audit-logs')
  listAuditLogs(@Headers('x-auth-is-admin') admin?: string) {
    return this.wsService.adminListAuditLogs(admin === 'true');
  }

  @Get('audit-logs/verify')
  verifyAuditChain(@Headers('x-auth-is-admin') admin?: string) {
    return this.wsService.adminVerifyAuditChain(admin === 'true');
  }
}
