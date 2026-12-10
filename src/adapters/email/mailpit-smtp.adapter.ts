import net from 'node:net';
import { Injectable } from '@nestjs/common';
import type { EmailProvider } from '../../ports';

export interface MailpitConfig {
  host: string;
  port: number;
  from: string;
  nodeEnv: string;
}

/**
 * Lightweight zero-external-dep SMTP email adapter dispatching to local Mailpit (TEC-003).
 */
@Injectable()
export class MailpitSmtpAdapter implements EmailProvider {
  public readonly sent: Array<{
    to: string;
    subject: string;
    text: string;
    headers?: Record<string, string>;
  }> = [];

  constructor(private readonly config: MailpitConfig) {}

  async sendEmail(input: {
    to: string;
    subject: string;
    text: string;
    headers?: Record<string, string>;
  }): Promise<void> {
    this.sent.push(input);
    if (this.config.nodeEnv === 'test') {
      return;
    }

    try {
      await this.dispatchSmtp(input.to, input.subject, input.text, input.headers);
    } catch {
      // Do not crash core auth flows if local Mailpit is temporarily offline
    }
  }

  private dispatchSmtp(
    to: string,
    subject: string,
    text: string,
    customHeaders?: Record<string, string>,
  ): Promise<void> {
    const cleanTo = to.replace(/[\r\n<>]/g, '');
    const cleanSubject = subject.replace(/[\r\n]/g, ' ');
    const safeBody = text.replace(/\r?\n/g, '\r\n').replace(/^\./gm, '..');
    const extraHeaderLines = Object.entries(customHeaders ?? {})
      .map(([k, v]) => `${k.replace(/[\r\n:]/g, '')}: ${v.replace(/[\r\n]/g, ' ')}`)
      .join('\r\n');
    const headerBlock = extraHeaderLines ? `\r\n${extraHeaderLines}` : '';

    return new Promise((resolve, reject) => {
      const socket = net.createConnection({ host: this.config.host, port: this.config.port });
      socket.setTimeout(3000);

      let step = 0;
      const commands = [
        'EHLO linzer-bl.local',
        `MAIL FROM:<${this.config.from}>`,
        `RCPT TO:<${cleanTo}>`,
        'DATA',
        `From: Linzer Hub <${this.config.from}>\r\nTo: <${cleanTo}>\r\nSubject: ${cleanSubject}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8${headerBlock}\r\n\r\n${safeBody}\r\n.`,
        'QUIT',
      ];

      socket.on('timeout', () => {
        socket.destroy();
        reject(new Error('SMTP timeout'));
      });
      socket.on('error', reject);
      socket.on('data', () => {
        const nextCmd = commands[step];
        step += 1;
        if (nextCmd) {
          socket.write(`${nextCmd}\r\n`);
        } else {
          socket.end();
          resolve();
        }
      });
    });
  }
}
