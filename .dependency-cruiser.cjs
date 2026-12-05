/** @type {import('dependency-cruiser').IConfiguration} */
module.exports = {
  forbidden: [
    {
      name: 'hexagonal-domain-ports-pure-ts',
      severity: 'error',
      comment: 'src/domain and src/ports must be pure TypeScript with zero NestJS, ORM, Redis, S3, or external SDK imports (ARC-002 / ADR-004).',
      from: { path: '^src/(domain|ports)' },
      to: {
        path: '^(src/(adapters|internal|config)|node_modules/(@nestjs|fastify|pg|drizzle-orm|ioredis|bullmq|libphonenumber-js|@aws-sdk|@node-rs|pino|nestjs-pino))',
      },
    },
  ],
  options: {
    doNotFollow: { path: 'node_modules' },
    tsConfig: { fileName: 'tsconfig.json' },
  },
};
