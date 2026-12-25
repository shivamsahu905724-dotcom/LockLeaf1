import crypto from 'node:crypto';
import mongoose, { Schema, type Document } from 'mongoose';

interface RateLimitEntry {
  ts: Date;
  reqId: string;
}

interface RollingRateLimitDoc extends Document {
  key: string;
  entries: RateLimitEntry[];
  expiresAt: Date;
}

const RollingRateLimitSchema = new Schema<RollingRateLimitDoc>({
  key: { type: String, required: true, unique: true, index: true },
  entries: {
    type: [
      {
        ts: { type: Date, required: true },
        reqId: { type: String, required: true },
      },
    ],
    default: [],
  },
  expiresAt: { type: Date, required: true, index: { expireAfterSeconds: 0 } },
});

const RollingRateLimitModel =
  mongoose.models.RollingRateLimit ||
  mongoose.model<RollingRateLimitDoc>('RollingRateLimit', RollingRateLimitSchema);

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
}

export async function consumeRollingRateLimit(
  key: string,
  maxAttempts: number,
  windowSeconds: number
): Promise<RateLimitResult> {
  const now = new Date();
  const cutoff = new Date(now.getTime() - windowSeconds * 1000);
  const expiresAt = new Date(now.getTime() + windowSeconds * 1000 + 60_000);
  const reqId = crypto.randomUUID();

  const doc = await RollingRateLimitModel.findOneAndUpdate(
    { key },
    [
      {
        $set: {
          validEntries: {
            $filter: {
              input: { $ifNull: ['$entries', []] },
              as: 'item',
              cond: { $gt: ['$$item.ts', cutoff] },
            },
          },
        },
      },
      {
        $set: {
          entries: {
            $cond: {
              if: { $lt: [{ $size: '$validEntries' }, maxAttempts] },
              then: { $concatArrays: ['$validEntries', [{ ts: now, reqId }]] },
              else: '$validEntries',
            },
          },
          expiresAt,
        },
      },
      { $unset: 'validEntries' },
    ],
    { returnDocument: 'after', upsert: true, updatePipeline: true }
  ).lean<RollingRateLimitDoc>();

  const entries = doc?.entries ?? [];
  const allowed = entries.some((e) => e.reqId === reqId);

  if (allowed) {
    return {
      allowed: true,
      remaining: Math.max(0, maxAttempts - entries.length),
      retryAfterSeconds: 0,
    };
  }

  const oldest = entries.reduce<number>((min, e) => {
    const t = new Date(e.ts).getTime();
    return t < min ? t : min;
  }, now.getTime());

  const retryAfterMs = Math.max(1000, oldest + windowSeconds * 1000 - now.getTime());
  return {
    allowed: false,
    remaining: 0,
    retryAfterSeconds: Math.ceil(retryAfterMs / 1000),
  };
}

export async function peekRollingRateLimit(
  key: string,
  maxAttempts: number,
  windowSeconds: number
): Promise<RateLimitResult> {
  const now = new Date();
  const cutoff = new Date(now.getTime() - windowSeconds * 1000);
  const doc = await RollingRateLimitModel.findOne({ key }).lean<RollingRateLimitDoc | null>();
  const valid = (doc?.entries ?? []).filter((e) => new Date(e.ts).getTime() > cutoff.getTime());
  if (valid.length < maxAttempts) {
    return {
      allowed: true,
      remaining: maxAttempts - valid.length,
      retryAfterSeconds: 0,
    };
  }
  const oldest = valid.reduce<number>((min, e) => {
    const t = new Date(e.ts).getTime();
    return t < min ? t : min;
  }, now.getTime());
  const retryAfterMs = Math.max(1000, oldest + windowSeconds * 1000 - now.getTime());
  return {
    allowed: false,
    remaining: 0,
    retryAfterSeconds: Math.ceil(retryAfterMs / 1000),
  };
}
