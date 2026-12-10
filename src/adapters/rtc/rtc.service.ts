import type {
  CreateRtcRoomRequest,
  RtcConsentType,
  RtcJoinTokenRequest,
  RtcJoinTokenResponse,
  RtcQosEvaluationResponse,
  RtcQosSampleRequest,
  RtcRecordingConsentDto,
  RtcRecordingConsentRequest,
  RtcRecordingToggleRequest,
  RtcRoomDto,
} from '@ffapp/contracts';
import {
  ConflictException,
  ForbiddenException,
  Inject,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { and, desc, eq, isNull, sql } from 'drizzle-orm';
import type { NodePgDatabase } from 'drizzle-orm/node-postgres';
import crypto from 'node:crypto';
import type { BlEnv } from '../../config/env.schema';
import { evaluateRbacPermission } from '../../domain/auth/rbac.policy';
import {
  evaluateRecordingConsentGate,
  evaluateRtcQosPolicy,
  generateEphemeralTurnCredentials,
  signLivekitAccessToken,
} from '../../domain/rtc/rtc.policy';
import {
  CACHE_PUBSUB,
  SYSTEM_REPOSITORY,
  type CachePubSubPort,
  type SystemRepository,
} from '../../ports';
import { AuditLogService } from '../audit/audit-log.service';
import { BL_ENV_CONFIG } from '../auth/auth.service';
import type { PostgresSystemRepository } from '../db/client';
import * as schema from '../db/schema';

@Injectable()
export class RtcService {
  constructor(
    @Inject(SYSTEM_REPOSITORY) private readonly repo: SystemRepository,
    @Inject(CACHE_PUBSUB) private readonly pubsub: CachePubSubPort,
    @Inject(AuditLogService) private readonly audit: AuditLogService,
    @Inject(BL_ENV_CONFIG) private readonly env: BlEnv,
  ) {}

  private get db(): NodePgDatabase<typeof schema> {
    return (this.repo as PostgresSystemRepository).getDatabase();
  }

  private async withTenantTx<T>(
    wid: string,
    fn: (tx: NodePgDatabase<typeof schema>) => Promise<T>,
  ): Promise<T> {
    return this.db.transaction(async (tx) => {
      await tx.execute(sql`SELECT set_config('app.current_tenant_id', ${wid}, true)`);
      return fn(tx as unknown as NodePgDatabase<typeof schema>);
    });
  }

  private async assertWorkspaceAccess(
    userId: string,
    isAdmin: boolean,
    wid: string,
    action: 'workspace:read' | 'item:write',
  ): Promise<void> {
    const [ws] = await this.db
      .select()
      .from(schema.workspaces)
      .where(and(eq(schema.workspaces.id, wid), isNull(schema.workspaces.deletedAt)))
      .limit(1);
    if (!ws) {
      throw new NotFoundException('Workspace not found.');
    }
    const [mem] = await this.db
      .select()
      .from(schema.workspaceMembers)
      .where(and(eq(schema.workspaceMembers.workspaceId, wid), eq(schema.workspaceMembers.userId, userId)))
      .limit(1);
    const verdict = evaluateRbacPermission({
      isSystemAdmin: isAdmin,
      workspaceRole: (mem?.role as never) ?? null,
      action,
    });
    if (!verdict.allowed) {
      throw new ForbiddenException(verdict.reason || 'Workspace membership required.');
    }
  }

  private toRoomDto(
    row: typeof schema.rtcRooms.$inferSelect,
    participantCount: number,
  ): RtcRoomDto {
    return {
      id: row.id,
      tenant_id: row.tenantId,
      host_user_id: row.hostUserId,
      title: row.title,
      livekit_room_name: row.livekitRoomName,
      recording_active: row.recordingActive,
      transcription_active: row.transcriptionActive,
      participant_count: participantCount,
      started_at: row.startedAt.toISOString(),
      ended_at: row.endedAt ? row.endedAt.toISOString() : null,
    };
  }

  private async publishRoomSignal(
    wid: string,
    roomId: string,
    signalType: 'recording_state' | 'peer_joined' | 'peer_left',
    data: Record<string, unknown>,
  ): Promise<void> {
    await this.pubsub
      .publishTenantEvent({
        event_id: crypto.randomUUID(),
        type: 'rtc.signal',
        tenant_id: wid,
        timestamp: new Date().toISOString(),
        payload: {
          room_id: roomId,
          signal_type: signalType,
          data,
        },
      })
      .catch(() => undefined);
  }

  async listRooms(userId: string, isAdmin: boolean, wid: string): Promise<RtcRoomDto[]> {
    await this.assertWorkspaceAccess(userId, isAdmin, wid, 'workspace:read');
    return this.withTenantTx(wid, async (tx) => {
      const rooms = await tx
        .select()
        .from(schema.rtcRooms)
        .where(and(eq(schema.rtcRooms.tenantId, wid), isNull(schema.rtcRooms.endedAt)))
        .orderBy(desc(schema.rtcRooms.startedAt));

      const results: RtcRoomDto[] = [];
      for (const r of rooms) {
        const active = await tx
          .select({ userId: schema.rtcRoomParticipants.userId })
          .from(schema.rtcRoomParticipants)
          .where(and(eq(schema.rtcRoomParticipants.roomId, r.id), isNull(schema.rtcRoomParticipants.leftAt)));
        results.push(this.toRoomDto(r, active.length));
      }
      return results;
    });
  }

  async createRoom(
    userId: string,
    isAdmin: boolean,
    wid: string,
    body: CreateRtcRoomRequest,
    traceId: string,
  ): Promise<RtcRoomDto> {
    await this.assertWorkspaceAccess(userId, isAdmin, wid, 'item:write');
    const id = crypto.randomUUID();
    const roomName = `tenant-${wid.slice(0, 8)}-room-${id.slice(0, 8)}`;

    const created = await this.withTenantTx(wid, async (tx) => {
      const [inserted] = await tx
        .insert(schema.rtcRooms)
        .values({
          id,
          tenantId: wid,
          hostUserId: userId,
          title: body.title,
          livekitRoomName: roomName,
          recordingActive: false,
          transcriptionActive: false,
        })
        .returning();
      return inserted!;
    });

    await this.audit.append({
      tenantId: wid,
      userId,
      action: 'rtc.room.created',
      targetType: 'rtc_room',
      targetId: created.id,
      metadata: { title: created.title, livekit_room_name: roomName },
      traceId,
    });

    return this.toRoomDto(created, 0);
  }

  async issueJoinToken(
    userId: string,
    isAdmin: boolean,
    wid: string,
    roomId: string,
    body: RtcJoinTokenRequest,
    traceId: string,
  ): Promise<RtcJoinTokenResponse> {
    await this.assertWorkspaceAccess(userId, isAdmin, wid, 'workspace:read');
    const now = new Date();
    const displayName = body.display_name || `user-${userId.slice(0, 8)}`;

    const { room, participantCount, consents } = await this.withTenantTx(wid, async (tx) => {
      const [found] = await tx
        .select()
        .from(schema.rtcRooms)
        .where(and(eq(schema.rtcRooms.id, roomId), eq(schema.rtcRooms.tenantId, wid)))
        .limit(1);
      if (!found || found.endedAt) {
        throw new NotFoundException('RTC room not found or already ended.');
      }

      await tx
        .insert(schema.rtcRoomParticipants)
        .values({
          roomId,
          userId,
          displayName,
          audioOnly: body.audio_only,
          joinedAt: now,
          leftAt: null,
        })
        .onConflictDoUpdate({
          target: [schema.rtcRoomParticipants.roomId, schema.rtcRoomParticipants.userId],
          set: {
            displayName,
            audioOnly: body.audio_only,
            joinedAt: now,
            leftAt: null,
          },
        });

      const active = await tx
        .select({ userId: schema.rtcRoomParticipants.userId })
        .from(schema.rtcRoomParticipants)
        .where(and(eq(schema.rtcRoomParticipants.roomId, roomId), isNull(schema.rtcRoomParticipants.leftAt)));

      const consentRows = await tx
        .select()
        .from(schema.rtcCallConsents)
        .where(eq(schema.rtcCallConsents.roomId, roomId));

      return { room: found, participantCount: active.length, consents: consentRows };
    });

    const turn = generateEphemeralTurnCredentials({
      turnHost: this.env.TURN_HOST,
      turnPort: this.env.TURN_PORT,
      sharedSecret: this.env.TURN_SHARED_SECRET,
      userId,
      ttlSeconds: this.env.TURN_CREDENTIAL_TTL_SEC,
    });

    const livekitToken = signLivekitAccessToken({
      apiKey: this.env.LIVEKIT_API_KEY,
      apiSecret: this.env.LIVEKIT_API_SECRET,
      userId,
      displayName,
      roomName: room.livekitRoomName,
      ttlSeconds: this.env.TURN_CREDENTIAL_TTL_SEC,
    });

    const userConsented = consents.some(
      (c) => c.userId === userId && c.consentType === 'recording' && c.granted,
    );
    const recordingActive = room.recordingActive || room.transcriptionActive;
    const recordingNotice = recordingActive
      ? userConsented
        ? 'Call recording or AI transcription is currently active in this room.'
        : 'NOTICE: Call recording or AI transcription is active in this room. Grant explicit consent or leave.'
      : null;

    await this.publishRoomSignal(wid, room.id, 'peer_joined', {
      user_id: userId,
      display_name: displayName,
      audio_only: body.audio_only,
    });

    await this.audit.append({
      tenantId: wid,
      userId,
      action: 'rtc.room.joined',
      targetType: 'rtc_room',
      targetId: room.id,
      metadata: { audio_only: body.audio_only, recording_active: recordingActive },
      traceId,
    });

    return {
      room: this.toRoomDto(room, participantCount),
      livekit_url: this.env.LIVEKIT_URL,
      livekit_token: livekitToken,
      ice_servers: turn.iceServers,
      turn_expires_at: turn.expiresAtIso,
      recording_banner_required: recordingActive,
      recording_notice: recordingNotice,
      simulcast_layers: body.audio_only ? ['audio_only'] : ['high', 'medium', 'low', 'audio_only'],
      consents: consents.map((c) => ({
        room_id: c.roomId,
        user_id: c.userId,
        consent_type: c.consentType as RtcConsentType,
        granted: c.granted,
        recorded_at: c.recordedAt.toISOString(),
      })),
    };
  }

  async recordConsent(
    userId: string,
    isAdmin: boolean,
    wid: string,
    roomId: string,
    body: RtcRecordingConsentRequest,
    traceId: string,
  ): Promise<RtcRecordingConsentDto> {
    await this.assertWorkspaceAccess(userId, isAdmin, wid, 'workspace:read');
    const now = new Date();

    const saved = await this.withTenantTx(wid, async (tx) => {
      const [found] = await tx
        .select()
        .from(schema.rtcRooms)
        .where(and(eq(schema.rtcRooms.id, roomId), eq(schema.rtcRooms.tenantId, wid)))
        .limit(1);
      if (!found) {
        throw new NotFoundException('RTC room not found.');
      }

      const [row] = await tx
        .insert(schema.rtcCallConsents)
        .values({
          roomId,
          userId,
          consentType: body.consent_type,
          granted: body.granted,
          recordedAt: now,
        })
        .onConflictDoUpdate({
          target: [schema.rtcCallConsents.roomId, schema.rtcCallConsents.userId, schema.rtcCallConsents.consentType],
          set: {
            granted: body.granted,
            recordedAt: now,
          },
        })
        .returning();

      // Immediately halt recording/transcription if any participant revokes consent.
      if (!body.granted) {
        if (body.consent_type === 'recording' && found.recordingActive) {
          await tx.update(schema.rtcRooms).set({ recordingActive: false }).where(eq(schema.rtcRooms.id, roomId));
        }
        if (body.consent_type === 'ai_transcription' && found.transcriptionActive) {
          await tx.update(schema.rtcRooms).set({ transcriptionActive: false }).where(eq(schema.rtcRooms.id, roomId));
        }
      }

      return row!;
    });

    if (!body.granted) {
      await this.publishRoomSignal(wid, roomId, 'recording_state', {
        consent_revoked_by: userId,
        consent_type: body.consent_type,
        active: false,
      });
    }

    await this.audit.append({
      tenantId: wid,
      userId,
      action: 'rtc.recording_consent.updated',
      targetType: 'rtc_room',
      targetId: roomId,
      metadata: { consent_type: body.consent_type, granted: body.granted },
      traceId,
    });

    return {
      room_id: saved.roomId,
      user_id: saved.userId,
      consent_type: saved.consentType as RtcConsentType,
      granted: saved.granted,
      recorded_at: saved.recordedAt.toISOString(),
    };
  }

  async setRecordingState(
    userId: string,
    isAdmin: boolean,
    wid: string,
    roomId: string,
    body: RtcRecordingToggleRequest,
    traceId: string,
  ): Promise<RtcRoomDto> {
    await this.assertWorkspaceAccess(userId, isAdmin, wid, 'item:write');

    const { updated, participantCount } = await this.withTenantTx(wid, async (tx) => {
      const [found] = await tx
        .select()
        .from(schema.rtcRooms)
        .where(and(eq(schema.rtcRooms.id, roomId), eq(schema.rtcRooms.tenantId, wid)))
        .limit(1);
      if (!found || found.endedAt) {
        throw new NotFoundException('RTC room not found or already ended.');
      }

      const activeParticipants = await tx
        .select({ userId: schema.rtcRoomParticipants.userId })
        .from(schema.rtcRoomParticipants)
        .where(and(eq(schema.rtcRoomParticipants.roomId, roomId), isNull(schema.rtcRoomParticipants.leftAt)));

      const activeUserIds = activeParticipants.map((p) => p.userId);
      if (activeUserIds.length === 0) {
        activeUserIds.push(userId);
      }

      if (body.active) {
        const consentRows = await tx
          .select()
          .from(schema.rtcCallConsents)
          .where(eq(schema.rtcCallConsents.roomId, roomId));
        const gate = evaluateRecordingConsentGate(activeUserIds, consentRows, body.consent_type);
        if (!gate.allowed) {
          throw new ConflictException(
            `CONSENT_REQUIRED: All active participants must grant ${body.consent_type} consent first.`,
          );
        }
      }

      const [next] = await tx
        .update(schema.rtcRooms)
        .set(
          body.consent_type === 'ai_transcription'
            ? { transcriptionActive: body.active }
            : { recordingActive: body.active },
        )
        .where(eq(schema.rtcRooms.id, roomId))
        .returning();

      return { updated: next!, participantCount: activeParticipants.length };
    });

    await this.publishRoomSignal(wid, roomId, 'recording_state', {
      consent_type: body.consent_type,
      recording_active: updated.recordingActive,
      transcription_active: updated.transcriptionActive,
    });

    await this.audit.append({
      tenantId: wid,
      userId,
      action: body.active ? 'rtc.recording.started' : 'rtc.recording.stopped',
      targetType: 'rtc_room',
      targetId: roomId,
      metadata: { consent_type: body.consent_type, active: body.active },
      traceId,
    });

    return this.toRoomDto(updated, participantCount);
  }

  async ingestQosSample(
    userId: string,
    isAdmin: boolean,
    wid: string,
    roomId: string,
    body: RtcQosSampleRequest,
  ): Promise<RtcQosEvaluationResponse> {
    await this.assertWorkspaceAccess(userId, isAdmin, wid, 'workspace:read');
    const evaluation = evaluateRtcQosPolicy(body);
    const now = new Date();

    await this.withTenantTx(wid, async (tx) => {
      const [found] = await tx
        .select({ id: schema.rtcRooms.id })
        .from(schema.rtcRooms)
        .where(and(eq(schema.rtcRooms.id, roomId), eq(schema.rtcRooms.tenantId, wid)))
        .limit(1);
      if (!found) {
        throw new NotFoundException('RTC room not found.');
      }

      await tx.insert(schema.rtcQosSamples).values({
        id: crypto.randomUUID(),
        tenantId: wid,
        roomId,
        userId,
        rttMs: Math.round(body.rtt_ms),
        jitterMs: body.jitter_ms,
        packetLossPct: body.packet_loss_pct,
        bitrateKbps: Math.round(body.bitrate_kbps),
        activeLayer: body.active_layer,
        recommendedLayer: evaluation.recommendedLayer,
        iceRestartCount: body.ice_restart_count,
        audioOnly: body.audio_only,
        recordedAt: now,
      });
    });

    return {
      recommended_layer: evaluation.recommendedLayer,
      degraded: evaluation.degraded,
      should_restart_ice: evaluation.shouldRestartIce,
      reason: evaluation.reason,
      recorded_at: now.toISOString(),
    };
  }

  async leaveRoom(
    userId: string,
    isAdmin: boolean,
    wid: string,
    roomId: string,
  ): Promise<{ left: boolean }> {
    await this.assertWorkspaceAccess(userId, isAdmin, wid, 'workspace:read');
    await this.withTenantTx(wid, async (tx) => {
      const [found] = await tx
        .select({ id: schema.rtcRooms.id })
        .from(schema.rtcRooms)
        .where(and(eq(schema.rtcRooms.id, roomId), eq(schema.rtcRooms.tenantId, wid)))
        .limit(1);
      if (!found) {
        throw new NotFoundException('RTC room not found.');
      }
      await tx
        .update(schema.rtcRoomParticipants)
        .set({ leftAt: new Date() })
        .where(and(eq(schema.rtcRoomParticipants.roomId, roomId), eq(schema.rtcRoomParticipants.userId, userId)));
    });
    await this.publishRoomSignal(wid, roomId, 'peer_left', { user_id: userId });
    return { left: true };
  }

  async endRoom(
    userId: string,
    isAdmin: boolean,
    wid: string,
    roomId: string,
    traceId: string,
  ): Promise<RtcRoomDto> {
    await this.assertWorkspaceAccess(userId, isAdmin, wid, 'item:write');
    const now = new Date();
    const ended = await this.withTenantTx(wid, async (tx) => {
      const [found] = await tx
        .select()
        .from(schema.rtcRooms)
        .where(and(eq(schema.rtcRooms.id, roomId), eq(schema.rtcRooms.tenantId, wid)))
        .limit(1);
      if (!found) {
        throw new NotFoundException('RTC room not found.');
      }
      await tx
        .update(schema.rtcRoomParticipants)
        .set({ leftAt: now })
        .where(and(eq(schema.rtcRoomParticipants.roomId, roomId), isNull(schema.rtcRoomParticipants.leftAt)));
      const [next] = await tx
        .update(schema.rtcRooms)
        .set({ endedAt: now, recordingActive: false, transcriptionActive: false })
        .where(eq(schema.rtcRooms.id, roomId))
        .returning();
      return next!;
    });

    await this.audit.append({
      tenantId: wid,
      userId,
      action: 'rtc.room.ended',
      targetType: 'rtc_room',
      targetId: roomId,
      metadata: {},
      traceId,
    });

    return this.toRoomDto(ended, 0);
  }
}
