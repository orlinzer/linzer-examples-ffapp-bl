import {
  AiApprovalDecisionRequestSchema,
  AiChatRequestSchema,
  AiFeedbackRequestSchema,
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
  Post,
  Res,
  UnauthorizedException,
} from '@nestjs/common';
import type { FastifyReply } from 'fastify';
import { AiRagService } from '../../adapters/ai/ai-rag.service';

function requireUserId(userId?: string): string {
  if (!userId) {
    throw new UnauthorizedException('Authentication context required.');
  }
  return userId;
}

@Controller('internal/v1/workspaces/:wid/ai')
export class AiInternalController {
  constructor(@Inject(AiRagService) private readonly ai: AiRagService) {}

  @Get('settings')
  getSettings(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Param('wid') wid: string,
  ) {
    return this.ai.getAiSettings(requireUserId(userId), isAdmin === 'true', wid);
  }

  @Get('threads')
  listThreads(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Param('wid') wid: string,
  ) {
    return this.ai.listThreads(requireUserId(userId), isAdmin === 'true', wid);
  }

  @Get('threads/:tid')
  getThreadMessages(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Param('wid') wid: string,
    @Param('tid') tid: string,
  ) {
    return this.ai.getThreadMessages(requireUserId(userId), isAdmin === 'true', wid, tid);
  }

  @Delete('threads/:tid')
  deleteThread(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
    @Param('tid') tid: string,
  ) {
    return this.ai.deleteThread(requireUserId(userId), isAdmin === 'true', wid, tid, traceId || 'trace-ai-del');
  }

  @Get('approvals')
  listApprovals(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Param('wid') wid: string,
  ) {
    return this.ai.listApprovals(requireUserId(userId), isAdmin === 'true', wid);
  }

  @Post('approvals/:aid')
  decideApproval(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
    @Param('aid') aid: string,
    @Body() body: unknown,
  ) {
    const parsed = AiApprovalDecisionRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid approval decision');
    }
    return this.ai.decideToolApproval(
      requireUserId(userId),
      isAdmin === 'true',
      wid,
      aid,
      parsed.data.decision,
      traceId || 'trace-ai-appr',
    );
  }

  @Post('messages/:mid/feedback')
  submitFeedback(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Param('wid') wid: string,
    @Param('mid') mid: string,
    @Body() body: unknown,
  ) {
    const parsed = AiFeedbackRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid rating');
    }
    return this.ai.submitMessageFeedback(requireUserId(userId), isAdmin === 'true', wid, mid, parsed.data.rating);
  }

  @Post('reindex')
  reindex(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Param('wid') wid: string,
  ) {
    return this.ai.reindexWorkspace(requireUserId(userId), isAdmin === 'true', wid);
  }

  @Post('chat')
  async streamChat(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
    @Body() body: unknown,
    @Res() reply: FastifyReply,
  ) {
    const parsed = AiChatRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid AI chat request');
    }
    const frames = await this.ai.executeChatTurn(
      requireUserId(userId),
      isAdmin === 'true',
      wid,
      parsed.data,
      traceId || 'trace-ai-chat',
    );
    reply.raw.writeHead(200, {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-transform',
    });
    for (const frame of frames) {
      reply.raw.write(`event: ${frame.event}\ndata: ${JSON.stringify(frame.data)}\n\n`);
    }
    reply.raw.end();
  }
}
