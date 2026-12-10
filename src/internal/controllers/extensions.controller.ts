import {
  CalendarIcsRequestSchema,
  DeferredAttributionClaimRequestSchema,
  DeferredAttributionCreateRequestSchema,
  GeoLocationTagRequestSchema,
  VoiceTranscribeRequestSchema,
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
  Query,
  UnauthorizedException,
} from '@nestjs/common';
import { ExtensionsService } from '../../adapters/extensions/extensions.service';

function requireUserId(userId?: string): string {
  if (!userId) {
    throw new UnauthorizedException('Authentication context required.');
  }
  return userId;
}

@Controller('internal/v1')
export class ExtensionsInternalController {
  constructor(@Inject(ExtensionsService) private readonly ext: ExtensionsService) {}

  @Post('workspaces/:wid/items/:id/location')
  tagLocation(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
    @Param('id') id: string,
    @Body() body: unknown,
  ) {
    const parsed = GeoLocationTagRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues.map((i) => i.message).join('; '));
    }
    return this.ext.tagItemLocation(
      requireUserId(userId),
      isAdmin === 'true',
      wid,
      id,
      parsed.data,
      traceId || 'trace-geo-tag',
    );
  }

  @Get('workspaces/:wid/geo/nearby')
  nearbyItems(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Param('wid') wid: string,
    @Query('lat') latStr: string | undefined,
    @Query('lng') lngStr: string | undefined,
    @Query('radius_km') radiusStr: string | undefined,
  ) {
    const lat = Number(latStr ?? '37.7749');
    const lng = Number(lngStr ?? '-122.4194');
    const radiusKm = Number(radiusStr ?? '10');
    if (Number.isNaN(lat) || Number.isNaN(lng) || Number.isNaN(radiusKm)) {
      throw new BadRequestException('Invalid lat/lng/radius_km query parameter.');
    }
    return this.ext.findNearbyItems(requireUserId(userId), isAdmin === 'true', wid, lat, lng, radiusKm);
  }

  @Post('workspaces/:wid/calendar/ics')
  calendarIcs(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Param('wid') wid: string,
    @Body() body: unknown,
  ) {
    const parsed = CalendarIcsRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues.map((i) => i.message).join('; '));
    }
    return this.ext.generateCalendarIcs(requireUserId(userId), isAdmin === 'true', wid, parsed.data);
  }

  @Post('workspaces/:wid/voice/transcribe')
  transcribeVoice(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Param('wid') wid: string,
    @Body() body: unknown,
  ) {
    const parsed = VoiceTranscribeRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues.map((i) => i.message).join('; '));
    }
    return this.ext.transcribeVoiceNote(requireUserId(userId), isAdmin === 'true', wid, parsed.data);
  }

  @Post('attribution/create')
  createAttribution(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Body() body: unknown,
  ) {
    const parsed = DeferredAttributionCreateRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues.map((i) => i.message).join('; '));
    }
    return this.ext.createDeferredAttribution(requireUserId(userId), parsed.data);
  }

  @Post('attribution/claim')
  claimAttribution(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Body() body: unknown,
  ) {
    const parsed = DeferredAttributionClaimRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues.map((i) => i.message).join('; '));
    }
    return this.ext.claimDeferredAttribution(userId, parsed.data);
  }
}
