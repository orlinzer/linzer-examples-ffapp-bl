import {
  CreateCommentRequestSchema,
  CreateImportRequestSchema,
  CreateItemRequestSchema,
  CreateSavedSearchRequestSchema,
  CreateWorkspaceRequestSchema,
  MediaPresignRequestSchema,
  SearchItemsQuerySchema,
  ToggleReactionRequestSchema,
  UpdateItemRequestSchema,
  UpdateWorkspaceRequestSchema,
  WorkspaceInviteRequestSchema,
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
  Put,
  Query,
  Res,
  UnauthorizedException,
} from '@nestjs/common';
import type { FastifyReply } from 'fastify';
import { WorkspaceService } from '../../adapters/workspace/workspace.service';

function requireUser(userId?: string): string {
  if (!userId) {
    throw new UnauthorizedException('Missing authenticated user context.');
  }
  return userId;
}

@Controller('internal/v1')
export class WorkspaceInternalController {
  constructor(@Inject(WorkspaceService) private readonly wsService: WorkspaceService) {}

  @Get('changelog')
  getChangelog() {
    return this.wsService.getChangelog();
  }

  @Get('public/workspaces/:slug')
  getPublicHub(@Param('slug') slug: string) {
    return this.wsService.getPublicHub(slug);
  }

  @Get('workspaces')
  listWorkspaces(@Headers('x-auth-user-id') userId?: string, @Headers('x-auth-is-admin') admin?: string) {
    return this.wsService.listWorkspaces(requireUser(userId), admin === 'true');
  }

  @Post('workspaces')
  createWorkspace(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Body() raw: unknown,
  ) {
    return this.wsService.createWorkspace(requireUser(userId), CreateWorkspaceRequestSchema.parse(raw), traceId);
  }

  @Patch('workspaces/:wid')
  updateWorkspace(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Param('wid') wid: string,
    @Body() raw: unknown,
  ) {
    return this.wsService.updateWorkspace(requireUser(userId), admin === 'true', wid, UpdateWorkspaceRequestSchema.parse(raw));
  }

  @Delete('workspaces/:wid')
  deleteWorkspace(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
  ) {
    return this.wsService.deleteWorkspace(requireUser(userId), admin === 'true', wid, traceId);
  }

  @Post('workspaces/:wid/invites')
  inviteMember(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
    @Body() raw: unknown,
  ) {
    return this.wsService.inviteMember(
      requireUser(userId),
      admin === 'true',
      wid,
      WorkspaceInviteRequestSchema.parse(raw),
      traceId,
    );
  }

  @Post('invites/:token/accept')
  acceptInvite(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('token') token: string,
  ) {
    return this.wsService.acceptInvite(requireUser(userId), token, traceId);
  }

  @Get('workspaces/:wid/items')
  listItems(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Param('wid') wid: string,
    @Query() rawQuery: Record<string, unknown>,
  ) {
    return this.wsService.listItems(requireUser(userId), admin === 'true', wid, SearchItemsQuerySchema.parse(rawQuery));
  }

  @Post('workspaces/:wid/items')
  createItem(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
    @Body() raw: unknown,
  ) {
    return this.wsService.createItem(requireUser(userId), admin === 'true', wid, CreateItemRequestSchema.parse(raw), traceId);
  }

  @Get('workspaces/:wid/items/:id')
  getItem(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Param('wid') wid: string,
    @Param('id') itemId: string,
  ) {
    return this.wsService.getItem(requireUser(userId), admin === 'true', wid, itemId);
  }

  @Patch('workspaces/:wid/items/:id')
  updateItem(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Headers('if-match') ifMatch: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
    @Param('id') itemId: string,
    @Body() raw: unknown,
  ) {
    return this.wsService.updateItem(
      requireUser(userId),
      admin === 'true',
      wid,
      itemId,
      UpdateItemRequestSchema.parse(raw),
      ifMatch,
      traceId,
    );
  }

  @Delete('workspaces/:wid/items/:id')
  softDeleteItem(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
    @Param('id') itemId: string,
  ) {
    return this.wsService.softDeleteItem(requireUser(userId), admin === 'true', wid, itemId, traceId);
  }

  @Get('workspaces/:wid/trash')
  listTrash(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Param('wid') wid: string,
  ) {
    return this.wsService.listTrash(requireUser(userId), admin === 'true', wid);
  }

  @Post('workspaces/:wid/items/:id/restore')
  restoreItem(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Param('wid') wid: string,
    @Param('id') itemId: string,
  ) {
    return this.wsService.restoreItem(requireUser(userId), admin === 'true', wid, itemId);
  }

  @Delete('workspaces/:wid/trash')
  emptyTrash(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
  ) {
    return this.wsService.emptyTrash(requireUser(userId), admin === 'true', wid, traceId);
  }

  @Get('workspaces/:wid/saved-searches')
  listSavedSearches(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Param('wid') wid: string,
  ) {
    return this.wsService.listSavedSearches(requireUser(userId), admin === 'true', wid);
  }

  @Post('workspaces/:wid/saved-searches')
  createSavedSearch(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Param('wid') wid: string,
    @Body() raw: unknown,
  ) {
    return this.wsService.createSavedSearch(requireUser(userId), admin === 'true', wid, CreateSavedSearchRequestSchema.parse(raw));
  }

  @Delete('workspaces/:wid/saved-searches/:sid')
  deleteSavedSearch(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Param('wid') wid: string,
    @Param('sid') sid: string,
  ) {
    return this.wsService.deleteSavedSearch(requireUser(userId), admin === 'true', wid, sid);
  }

  @Get('workspaces/:wid/items/:id/comments')
  listComments(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Param('wid') wid: string,
    @Param('id') itemId: string,
  ) {
    return this.wsService.listComments(requireUser(userId), admin === 'true', wid, itemId);
  }

  @Post('workspaces/:wid/items/:id/comments')
  createComment(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Param('wid') wid: string,
    @Param('id') itemId: string,
    @Body() raw: unknown,
  ) {
    return this.wsService.createComment(requireUser(userId), admin === 'true', wid, itemId, CreateCommentRequestSchema.parse(raw));
  }

  @Get('workspaces/:wid/items/:id/reactions')
  listReactions(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Param('wid') wid: string,
    @Param('id') itemId: string,
  ) {
    return this.wsService.listReactions(requireUser(userId), admin === 'true', wid, itemId);
  }

  @Post('workspaces/:wid/items/:id/reactions')
  toggleReaction(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Param('wid') wid: string,
    @Param('id') itemId: string,
    @Body() raw: unknown,
  ) {
    return this.wsService.toggleReaction(requireUser(userId), admin === 'true', wid, itemId, ToggleReactionRequestSchema.parse(raw));
  }

  @Get('workspaces/:wid/items/:id/activity')
  listActivities(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Param('wid') wid: string,
    @Param('id') itemId: string,
  ) {
    return this.wsService.listActivities(requireUser(userId), admin === 'true', wid, itemId);
  }

  @Get('workspaces/:wid/items/:id/pdf')
  async exportPdf(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Param('wid') wid: string,
    @Param('id') itemId: string,
    @Res() reply: FastifyReply,
  ) {
    const pdfBuffer = await this.wsService.exportItemPdf(requireUser(userId), admin === 'true', wid, itemId);
    reply.header('content-type', 'application/pdf');
    reply.header('content-disposition', `attachment; filename="item-${itemId}.pdf"`);
    reply.send(pdfBuffer);
  }

  @Post('users/:uid/follow')
  followUser(@Headers('x-auth-user-id') userId: string | undefined, @Param('uid') targetId: string) {
    return this.wsService.toggleFollow(requireUser(userId), targetId, true);
  }

  @Delete('users/:uid/follow')
  unfollowUser(@Headers('x-auth-user-id') userId: string | undefined, @Param('uid') targetId: string) {
    return this.wsService.toggleFollow(requireUser(userId), targetId, false);
  }

  @Post('workspaces/:wid/media/presign')
  presignMedia(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Param('wid') wid: string,
    @Body() raw: unknown,
  ) {
    return this.wsService.presignMedia(requireUser(userId), admin === 'true', wid, MediaPresignRequestSchema.parse(raw));
  }

  @Put('workspaces/:wid/media/:id/upload')
  uploadMedia(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Headers('content-type') contentType: string | undefined,
    @Param('wid') wid: string,
    @Param('id') assetId: string,
    @Body() raw: unknown,
  ) {
    const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(typeof raw === 'string' ? raw : JSON.stringify(raw ?? {}));
    if (buf.length === 0) {
      throw new BadRequestException('Empty media upload body.');
    }
    return this.wsService.uploadMediaBytes(requireUser(userId), admin === 'true', wid, assetId, buf, contentType ?? 'application/octet-stream');
  }

  @Post('workspaces/:wid/media/:id/complete')
  completeMedia(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Param('wid') wid: string,
    @Param('id') assetId: string,
  ) {
    return this.wsService.completeMediaScan(requireUser(userId), admin === 'true', wid, assetId);
  }

  @Get('workspaces/:wid/media')
  listMedia(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Param('wid') wid: string,
    @Query('item_id') itemId?: string,
  ) {
    return this.wsService.listMediaAssets(requireUser(userId), admin === 'true', wid, itemId);
  }

  @Get('workspaces/:wid/media/:id/download')
  async downloadMedia(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Param('wid') wid: string,
    @Param('id') assetId: string,
    @Res() reply: FastifyReply,
  ) {
    const file = await this.wsService.downloadMedia(requireUser(userId), admin === 'true', wid, assetId);
    reply.header('content-type', file.mimeType);
    reply.header('content-disposition', `attachment; filename="${file.filename}"`);
    reply.send(file.buffer);
  }

  @Post('workspaces/:wid/imports')
  createImport(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') admin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
    @Body() raw: unknown,
  ) {
    return this.wsService.createImportJob(requireUser(userId), admin === 'true', wid, CreateImportRequestSchema.parse(raw), traceId);
  }

  @Get('jobs/:id')
  getJob(@Headers('x-auth-user-id') userId: string | undefined, @Param('id') jobId: string) {
    return this.wsService.getJob(requireUser(userId), jobId);
  }
}
