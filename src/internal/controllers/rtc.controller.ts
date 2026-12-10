import {
  CreateRtcRoomRequestSchema,
  RtcJoinTokenRequestSchema,
  RtcQosSampleRequestSchema,
  RtcRecordingConsentRequestSchema,
  RtcRecordingToggleRequestSchema,
} from '@ffapp/contracts';
import {
  BadRequestException,
  Body,
  Controller,
  Get,
  Headers,
  Inject,
  Param,
  Post,
  UnauthorizedException,
} from '@nestjs/common';
import { RtcService } from '../../adapters/rtc/rtc.service';

function requireUserId(userId?: string): string {
  if (!userId) {
    throw new UnauthorizedException('Authentication context required.');
  }
  return userId;
}

@Controller('internal/v1/workspaces/:wid/rtc')
export class RtcInternalController {
  constructor(@Inject(RtcService) private readonly rtc: RtcService) {}

  @Get('rooms')
  listRooms(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Param('wid') wid: string,
  ) {
    return this.rtc.listRooms(requireUserId(userId), isAdmin === 'true', wid);
  }

  @Post('rooms')
  createRoom(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
    @Body() body: unknown,
  ) {
    const parsed = CreateRtcRoomRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues.map((i) => i.message).join('; '));
    }
    return this.rtc.createRoom(requireUserId(userId), isAdmin === 'true', wid, parsed.data, traceId || 'trace-rtc-new');
  }

  @Post('rooms/:id/token')
  issueJoinToken(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
    @Param('id') id: string,
    @Body() body: unknown,
  ) {
    const parsed = RtcJoinTokenRequestSchema.safeParse(body ?? {});
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues.map((i) => i.message).join('; '));
    }
    return this.rtc.issueJoinToken(
      requireUserId(userId),
      isAdmin === 'true',
      wid,
      id,
      parsed.data,
      traceId || 'trace-rtc-join',
    );
  }

  @Post('rooms/:id/recording-consent')
  recordConsent(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
    @Param('id') id: string,
    @Body() body: unknown,
  ) {
    const parsed = RtcRecordingConsentRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues.map((i) => i.message).join('; '));
    }
    return this.rtc.recordConsent(
      requireUserId(userId),
      isAdmin === 'true',
      wid,
      id,
      parsed.data,
      traceId || 'trace-rtc-consent',
    );
  }

  @Post('rooms/:id/recording')
  toggleRecording(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
    @Param('id') id: string,
    @Body() body: unknown,
  ) {
    const parsed = RtcRecordingToggleRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues.map((i) => i.message).join('; '));
    }
    return this.rtc.setRecordingState(
      requireUserId(userId),
      isAdmin === 'true',
      wid,
      id,
      parsed.data,
      traceId || 'trace-rtc-rec',
    );
  }

  @Post('rooms/:id/qos')
  ingestQos(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Param('wid') wid: string,
    @Param('id') id: string,
    @Body() body: unknown,
  ) {
    const parsed = RtcQosSampleRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues.map((i) => i.message).join('; '));
    }
    return this.rtc.ingestQosSample(requireUserId(userId), isAdmin === 'true', wid, id, parsed.data);
  }

  @Post('rooms/:id/leave')
  leaveRoom(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Param('wid') wid: string,
    @Param('id') id: string,
  ) {
    return this.rtc.leaveRoom(requireUserId(userId), isAdmin === 'true', wid, id);
  }

  @Post('rooms/:id/end')
  endRoom(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
    @Param('id') id: string,
  ) {
    return this.rtc.endRoom(requireUserId(userId), isAdmin === 'true', wid, id, traceId || 'trace-rtc-end');
  }
}
