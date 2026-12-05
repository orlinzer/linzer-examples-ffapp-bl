# Build context is root linzer-examples-ffapp directory
FROM node:24-alpine AS builder
WORKDIR /workspace

COPY linzer-examples-ffapp-shared/package*.json ./linzer-examples-ffapp-shared/
COPY linzer-examples-ffapp-shared/tsconfig.base.json ./linzer-examples-ffapp-shared/
COPY linzer-examples-ffapp-shared/packages/contracts ./linzer-examples-ffapp-shared/packages/contracts
COPY linzer-examples-ffapp-bl/package*.json ./linzer-examples-ffapp-bl/

RUN cd linzer-examples-ffapp-shared && npm install --workspace=@ffapp/contracts --include-workspace-root && npm run build -w @ffapp/contracts
RUN cd linzer-examples-ffapp-bl && npm install

COPY linzer-examples-ffapp-bl/ ./linzer-examples-ffapp-bl/
RUN cd linzer-examples-ffapp-bl && npm run build

FROM node:24-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production

RUN addgroup -S appgroup && adduser -S appuser -G appgroup

COPY --from=builder /workspace/linzer-examples-ffapp-shared/packages/contracts /shared/packages/contracts
COPY --from=builder /workspace/linzer-examples-ffapp-bl/package*.json ./
COPY --from=builder /workspace/linzer-examples-ffapp-bl/node_modules ./node_modules
COPY --from=builder /workspace/linzer-examples-ffapp-bl/dist ./dist
COPY --from=builder /workspace/linzer-examples-ffapp-bl/drizzle ./drizzle
COPY --from=builder /workspace/linzer-examples-ffapp-bl/scripts ./scripts
COPY --from=builder /workspace/linzer-examples-ffapp-bl/src ./src
COPY --from=builder /workspace/linzer-examples-ffapp-bl/tsconfig.json ./tsconfig.json

RUN rm -rf ./node_modules/@ffapp/contracts && mkdir -p ./node_modules/@ffapp && cp -r /shared/packages/contracts ./node_modules/@ffapp/contracts
RUN chown -R appuser:appgroup /app

USER appuser
EXPOSE 4100
CMD ["node", "dist/main.js"]
