import {
  CreateBucketCommand,
  DeleteObjectCommand,
  GetObjectCommand,
  HeadBucketCommand,
  PutObjectCommand,
  S3Client,
} from '@aws-sdk/client-s3';
import { Injectable } from '@nestjs/common';
import type { DependencyCheck } from '@ffapp/contracts';
import type { ObjectStore } from '../../ports';

const REQUIRED_BUCKETS = ['ffapp-quarantine', 'ffapp-media', 'ffapp-exports'] as const;

@Injectable()
export class MinioObjectStoreAdapter implements ObjectStore {
  private readonly client: S3Client;

  constructor(endpoint: string, accessKeyId: string, secretAccessKey: string) {
    this.client = new S3Client({
      endpoint,
      region: 'us-east-1',
      forcePathStyle: true,
      credentials: { accessKeyId, secretAccessKey },
      requestHandler: {
        requestTimeout: 5000,
      },
    });
  }

  async ensureBuckets(): Promise<void> {
    for (const bucket of REQUIRED_BUCKETS) {
      try {
        await this.client.send(new HeadBucketCommand({ Bucket: bucket }));
      } catch {
        await this.client.send(new CreateBucketCommand({ Bucket: bucket }));
      }
    }
  }

  async ping(): Promise<DependencyCheck> {
    const start = Date.now();
    try {
      await this.ensureBuckets();
      return { status: 'ok', latency_ms: Date.now() - start };
    } catch (error) {
      return {
        status: 'down',
        latency_ms: Date.now() - start,
        detail: error instanceof Error ? error.message : 'MinIO check failed',
      };
    }
  }

  async createPresignedPutUrl(bucket: string, key: string, ttlSec: number): Promise<string> {
    return `${bucket}/${key}?ttl=${ttlSec}`;
  }

  async putObjectText(bucket: string, key: string, body: string, contentType: string): Promise<void> {
    await this.putObjectBuffer(bucket, key, Buffer.from(body, 'utf8'), contentType);
  }

  async putObjectBuffer(bucket: string, key: string, body: Buffer, contentType: string): Promise<void> {
    await this.ensureBuckets();
    await this.client.send(
      new PutObjectCommand({
        Bucket: bucket,
        Key: key,
        Body: body,
        ContentType: contentType,
      }),
    );
  }

  async getObjectBuffer(bucket: string, key: string): Promise<Buffer> {
    const res = await this.client.send(new GetObjectCommand({ Bucket: bucket, Key: key }));
    if (!res.Body) {
      throw new Error(`Empty object body for ${bucket}/${key}`);
    }
    const bytes = await res.Body.transformToByteArray();
    return Buffer.from(bytes);
  }

  async deleteObject(bucket: string, key: string): Promise<void> {
    await this.client.send(new DeleteObjectCommand({ Bucket: bucket, Key: key }));
  }
}
