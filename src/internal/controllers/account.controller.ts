import {
  LinkIdentityRequestSchema,
  RbacActionSchema,
  UpdateProfileRequestSchema,
} from '@ffapp/contracts';
import {
  BadRequestException,
  Body,
  Controller,
  Delete,
  Get,
  Headers,
  Inject,
  Param,
  Patch,
  Post,
  Query,
  UnauthorizedException,
} from '@nestjs/common';
import { AuthService } from '../../adapters/auth/auth.service';

function requireUser(userId?: string): string {
  if (!userId) {
    throw new UnauthorizedException('Missing authenticated user context.');
  }
  return userId;
}

@Controller('internal/v1')
export class AccountInternalController {
  constructor(@Inject(AuthService) private readonly authService: AuthService) {}

  @Get('me')
  getMe(@Headers('x-auth-user-id') userId?: string) {
    return this.authService.getMe(requireUser(userId));
  }

  @Patch('me')
  updateMe(@Headers('x-auth-user-id') userId: string | undefined, @Body() raw: unknown) {
    const body = UpdateProfileRequestSchema.parse(raw);
    return this.authService.updateMe(requireUser(userId), body);
  }

  @Get('me/sessions')
  listSessions(
    @Headers('x-auth-user-id') userId?: string,
    @Headers('x-auth-session-id') sessionId?: string,
  ) {
    return this.authService.listSessions(requireUser(userId), sessionId);
  }

  @Delete('me/sessions/:id')
  revokeSession(@Headers('x-auth-user-id') userId: string | undefined, @Param('id') sessionId: string) {
    const uid = requireUser(userId);
    if (sessionId === 'all') {
      return this.authService.revokeAllSessions(uid);
    }
    return this.authService.revokeSession(uid, sessionId);
  }

  @Get('me/identities')
  listIdentities(@Headers('x-auth-user-id') userId?: string) {
    return this.authService.listIdentities(requireUser(userId));
  }

  @Post('me/identities')
  linkIdentity(@Headers('x-auth-user-id') userId: string | undefined, @Body() raw: unknown) {
    const body = LinkIdentityRequestSchema.parse(raw);
    return this.authService.linkIdentity(requireUser(userId), body);
  }

  @Delete('me/identities/:id')
  unlinkIdentity(@Headers('x-auth-user-id') userId: string | undefined, @Param('id') identityId: string) {
    return this.authService.unlinkIdentity(requireUser(userId), identityId);
  }

  @Post('me/export')
  startExport(@Headers('x-auth-user-id') userId?: string) {
    return this.authService.startGdprExport(requireUser(userId));
  }

  @Get('me/export/:id')
  getExport(@Headers('x-auth-user-id') userId: string | undefined, @Param('id') jobId: string) {
    return this.authService.getGdprExportJob(requireUser(userId), jobId);
  }

  @Delete('me')
  deleteMe(@Headers('x-auth-user-id') userId?: string) {
    return this.authService.deleteAccountSelfService(requireUser(userId));
  }

  @Get('workspaces/:wid/rbac-check')
  checkRbac(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdminRaw: string | undefined,
    @Param('wid') workspaceId: string,
    @Query('action') actionRaw?: string,
  ) {
    const parsedAction = RbacActionSchema.safeParse(actionRaw);
    if (!parsedAction.success) {
      throw new BadRequestException('Invalid RBAC action query parameter.');
    }
    return this.authService.checkWorkspaceRbac(
      requireUser(userId),
      isAdminRaw === 'true',
      workspaceId,
      parsedAction.data,
    );
  }
}
