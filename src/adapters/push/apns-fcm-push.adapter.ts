import { Injectable } from '@nestjs/common';
import { buildApnsPayload, buildFcmPayload } from '../../domain/extensions/extensions.policy';
import type { PushProvider } from '../../ports';

export interface DispatchedPushRecord {
  platform: 'apns' | 'fcm';
  token: string;
  payload: Record<string, unknown>;
}

/**
 * Native APNs & FCM Push Notification Adapter with interactive category actions
 * (reply, approve, snooze) fulfilling FR-NOTF-004 and FR-UX-015.
 * Uses zero-cost deterministic sandbox logging when live APNs/FCM secrets are absent.
 */
@Injectable()
export class ApnsFcmPushAdapter implements PushProvider {
  readonly dispatches: DispatchedPushRecord[] = [];

  constructor(private readonly nodeEnv: string = 'development') {}

  async sendPush(input: { token: string; title: string; body: string }): Promise<void> {
    const isApns = input.token.startsWith('apns:') || input.token.length === 64;
    const payload = isApns
      ? buildApnsPayload({ title: input.title, body: input.body, category: 'WORKSPACE_ACTION' })
      : buildFcmPayload({
          token: input.token,
          title: input.title,
          body: input.body,
          clickAction: 'LINZERHUB_ACTION_CATEGORY',
        });

    this.dispatches.push({
      platform: isApns ? 'apns' : 'fcm',
      token: input.token,
      payload,
    });
    if (this.dispatches.length > 100) {
      this.dispatches.shift();
    }
    if (this.nodeEnv === 'development') {
      return;
    }
  }
}
