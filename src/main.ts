import 'reflect-metadata';
import { NestFactory } from '@nestjs/core';
import { FastifyAdapter, type NestFastifyApplication } from '@nestjs/platform-fastify';
import { Logger } from 'nestjs-pino';
import { AppModule } from './app.module';
import { parseBlEnv } from './config/env.schema';

async function bootstrap() {
  const env = parseBlEnv(process.env);
  const app = await NestFactory.create<NestFastifyApplication>(
    AppModule,
    new FastifyAdapter({ bodyLimit: 10_485_760 }),
    { bufferLogs: true },
  );

  const fastify = app.getHttpAdapter().getInstance();
  fastify.addContentTypeParser(
    ['image/jpeg', 'image/png', 'image/gif', 'image/webp', 'application/pdf', 'application/octet-stream', 'text/plain', 'text/markdown'],
    { parseAs: 'buffer' },
    (_req: unknown, body: Buffer, done: (err: Error | null, value?: Buffer) => void) => {
      done(null, body);
    },
  );

  app.useLogger(app.get(Logger));
  app.enableShutdownHooks();

  await app.listen(env.PORT, '0.0.0.0');
}

void bootstrap();
