import { Router, type Response } from 'express';
import mongoose from 'mongoose';
import { z } from 'zod';
import { requireAuth, type AuthenticatedRequest } from '../middleware/auth.js';
import { AccountModel } from '../models/Account.js';
import {
  IdempotencyRecordModel,
  VaultEntryModel,
  VaultFileModel,
  VaultFolderModel,
} from '../models/Vault.js';
import { randomUuid } from '../utils/crypto.js';

const folderColorSchema = z.enum(['lilac', 'amber', 'mint', 'blue', 'rose', 'slate']);
const vaultCategorySchema = z.enum(['passwords', 'files', 'projects']);

async function nextAccountRevision(accountId: string): Promise<number> {
  const updated = await AccountModel.findOneAndUpdate(
    { accountId },
    { $inc: { vaultRevision: 1 } },
    { returnDocument: 'after' }
  );
  return updated?.vaultRevision ?? 1;
}

async function checkIdempotency(
  accountId: string,
  key: string | undefined,
  res: Response
): Promise<boolean> {
  if (!key) return false;
  const existing = await IdempotencyRecordModel.findOne({ accountId, key });
  if (existing) {
    res.status(existing.statusCode).json(existing.responseBody);
    return true;
  }
  return false;
}

async function saveIdempotency(
  accountId: string,
  key: string | undefined,
  statusCode: number,
  responseBody: Record<string, unknown>
): Promise<void> {
  if (!key) return;
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);
  await IdempotencyRecordModel.updateOne(
    { accountId, key },
    { $setOnInsert: { accountId, key, statusCode, responseBody, expiresAt } },
    { upsert: true }
  ).catch(() => {});
}

function isUnsupportedTransactionError(err: unknown): boolean {
  const candidates: unknown[] = [err];
  if (err && typeof err === 'object') {
    if ('cause' in err) candidates.push((err as { cause?: unknown }).cause);
    if ('originalError' in err) candidates.push((err as { originalError?: unknown }).originalError);
  }
  return candidates.some((candidate) => {
    if (!candidate || typeof candidate !== 'object') return false;
    const msg = candidate instanceof Error ? candidate.message : '';
    const code = 'code' in candidate ? (candidate as { code?: unknown }).code : undefined;
    return (
      code === 20 ||
      msg.includes('Transaction numbers are only allowed') ||
      msg.includes('replica set') ||
      msg.includes('does not support retryable writes')
    );
  });
}

async function withOptionalTransaction<T>(fn: (session?: mongoose.ClientSession) => Promise<T>): Promise<T> {
  const session = await mongoose.startSession();
  try {
    let result!: T;
    await session.withTransaction(async () => {
      result = await fn(session);
    });
    return result;
  } catch (err: unknown) {
    if (isUnsupportedTransactionError(err)) {
      return fn(undefined);
    }
    throw err;
  } finally {
    await session.endSession();
  }
}

export function createVaultRouter(): Router {
  const router = Router();
  router.use(requireAuth);

  // Sync folders & entries (full or incremental sinceRevision)
  router.get('/sync', async (req: AuthenticatedRequest, res) => {
    const accountId = req.accountId!;
    const sinceRaw = req.query.sinceRevision;
    const sinceRevision =
      typeof sinceRaw === 'string' && /^\d+$/.test(sinceRaw)
        ? Number.parseInt(sinceRaw, 10)
        : 0;

    const account = await AccountModel.findOne({ accountId }).lean();
    if (!account) {
      res.status(404).json({ error: 'ACCOUNT_NOT_FOUND', message: 'Account not found.' });
      return;
    }

    const filter =
      sinceRevision > 0
        ? { accountId, revision: { $gt: sinceRevision } }
        : { accountId, isDeleted: false };

    const [folders, entries] = await Promise.all([
      VaultFolderModel.find(filter).sort({ updatedAt: -1 }).lean(),
      VaultEntryModel.find(filter).sort({ updatedAt: -1 }).lean(),
    ]);

    res.json({
      vaultRevision: account.vaultRevision,
      folders: folders.map((f) => ({
        folderId: f.folderId,
        color: f.color,
        category: f.category ?? 'passwords',
        parentFolderId: f.parentFolderId ?? null,
        isSystemRoot: Boolean(f.isSystemRoot),
        systemKey: f.systemKey ?? null,
        ciphertext: f.ciphertext,
        iv: f.iv,
        cryptoVersion: f.cryptoVersion,
        revision: f.revision,
        isDeleted: f.isDeleted,
        deletedAt: f.deletedAt,
        createdAt: f.createdAt,
        updatedAt: f.updatedAt,
      })),
      entries: entries.map((e) => ({
        entryId: e.entryId,
        folderId: e.folderId,
        isFavorite: e.isFavorite,
        isTrashed: e.isTrashed,
        trashedAt: e.trashedAt,
        ciphertext: e.ciphertext,
        iv: e.iv,
        cryptoVersion: e.cryptoVersion,
        revision: e.revision,
        isDeleted: e.isDeleted,
        deletedAt: e.deletedAt,
        createdAt: e.createdAt,
        updatedAt: e.updatedAt,
      })),
    });
  });

  // Create Folder
  router.post('/folders', async (req: AuthenticatedRequest, res) => {
    const accountId = req.accountId!;
    const idemKey = req.header('idempotency-key');
    if (await checkIdempotency(accountId, idemKey, res)) return;

    const parsed = z
      .object({
        folderId: z.string().uuid().optional(),
        color: folderColorSchema.default('slate'),
        category: vaultCategorySchema.default('passwords'),
        parentFolderId: z.string().uuid().nullable().default(null),
        systemKey: vaultCategorySchema.nullable().optional(),
        ciphertext: z.string().min(1).max(4096),
        iv: z.string().min(12).max(128),
        cryptoVersion: z.number().int().min(1).max(10).default(1),
      })
      .safeParse(req.body);

    if (!parsed.success) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Invalid folder payload.' });
      return;
    }

    const systemKey = parsed.data.systemKey ?? null;
    const isSystemRoot = systemKey !== null;
    const category = systemKey ?? parsed.data.category;
    const parentFolderId = isSystemRoot ? null : parsed.data.parentFolderId;

    if (systemKey) {
      const existingRoot = await VaultFolderModel.findOne({
        accountId,
        systemKey,
        isDeleted: false,
      });
      if (existingRoot) {
        const account = await AccountModel.findOne({ accountId }).lean();
        res.status(200).json({
          vaultRevision: account?.vaultRevision ?? existingRoot.revision,
          folder: {
            folderId: existingRoot.folderId,
            color: existingRoot.color,
            category: existingRoot.category ?? 'passwords',
            parentFolderId: existingRoot.parentFolderId ?? null,
            isSystemRoot: Boolean(existingRoot.isSystemRoot),
            systemKey: existingRoot.systemKey ?? null,
            ciphertext: existingRoot.ciphertext,
            iv: existingRoot.iv,
            cryptoVersion: existingRoot.cryptoVersion,
            revision: existingRoot.revision,
            isDeleted: existingRoot.isDeleted,
            createdAt: existingRoot.createdAt,
            updatedAt: existingRoot.updatedAt,
          },
        });
        return;
      }
    }

    if (parentFolderId) {
      const parentExists = await VaultFolderModel.exists({
        accountId,
        folderId: parentFolderId,
        isDeleted: false,
      });
      if (!parentExists) {
        res.status(400).json({ error: 'INVALID_FOLDER', message: 'Parent folder does not exist.' });
        return;
      }
    }

    const folderId = parsed.data.folderId ?? randomUuid();
    const revision = await nextAccountRevision(accountId);

    const folder = await VaultFolderModel.create({
      folderId,
      accountId,
      color: parsed.data.color,
      category,
      parentFolderId,
      isSystemRoot,
      systemKey,
      ciphertext: parsed.data.ciphertext,
      iv: parsed.data.iv,
      cryptoVersion: parsed.data.cryptoVersion,
      revision,
      isDeleted: false,
      deletedAt: null,
    });

    const body = {
      vaultRevision: revision,
      folder: {
        folderId: folder.folderId,
        color: folder.color,
        category: folder.category,
        parentFolderId: folder.parentFolderId,
        isSystemRoot: folder.isSystemRoot,
        systemKey: folder.systemKey,
        ciphertext: folder.ciphertext,
        iv: folder.iv,
        cryptoVersion: folder.cryptoVersion,
        revision: folder.revision,
        isDeleted: folder.isDeleted,
        createdAt: folder.createdAt,
        updatedAt: folder.updatedAt,
      },
    };
    await saveIdempotency(accountId, idemKey, 201, body);
    res.status(201).json(body);
  });

  // Update Folder (with optimistic concurrency conflict detection)
  router.patch('/folders/:folderId', async (req: AuthenticatedRequest, res) => {
    const accountId = req.accountId!;
    const folderId = String(req.params.folderId);
    const parsed = z
      .object({
        expectedRevision: z.number().int().min(1),
        color: folderColorSchema.optional(),
        ciphertext: z.string().min(1).max(4096).optional(),
        iv: z.string().min(12).max(128).optional(),
      })
      .safeParse(req.body);

    if (!parsed.success) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Invalid folder update payload.' });
      return;
    }

    const existing = await VaultFolderModel.findOne({ accountId, folderId });
    if (!existing || existing.isDeleted) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'Folder not found.' });
      return;
    }

    if (existing.isSystemRoot) {
      res.status(403).json({
        error: 'SYSTEM_FOLDER_LOCKED',
        message: 'Permanent root categories cannot be renamed or modified.',
      });
      return;
    }

    if (existing.revision !== parsed.data.expectedRevision) {
      res.status(409).json({
        error: 'CONFLICT',
        message: 'Folder was modified on another device.',
        serverRecord: {
          folderId: existing.folderId,
          color: existing.color,
          ciphertext: existing.ciphertext,
          iv: existing.iv,
          cryptoVersion: existing.cryptoVersion,
          revision: existing.revision,
          isDeleted: existing.isDeleted,
          updatedAt: existing.updatedAt,
        },
      });
      return;
    }

    const revision = await nextAccountRevision(accountId);
    if (parsed.data.color) existing.color = parsed.data.color;
    if (parsed.data.ciphertext && parsed.data.iv) {
      existing.ciphertext = parsed.data.ciphertext;
      existing.iv = parsed.data.iv;
    }
    existing.revision = revision;
    await existing.save();

    res.json({
      vaultRevision: revision,
      folder: {
        folderId: existing.folderId,
        color: existing.color,
        category: existing.category ?? 'passwords',
        parentFolderId: existing.parentFolderId ?? null,
        isSystemRoot: Boolean(existing.isSystemRoot),
        systemKey: existing.systemKey ?? null,
        ciphertext: existing.ciphertext,
        iv: existing.iv,
        cryptoVersion: existing.cryptoVersion,
        revision: existing.revision,
        isDeleted: existing.isDeleted,
        createdAt: existing.createdAt,
        updatedAt: existing.updatedAt,
      },
    });
  });

  // Delete Folder -> Moves affected entries (including trashed) to Unfiled (folderId: null)
  router.delete('/folders/:folderId', async (req: AuthenticatedRequest, res) => {
    const accountId = req.accountId!;
    const folderId = String(req.params.folderId);

    const folder = await VaultFolderModel.findOne({ accountId, folderId, isDeleted: false });
    if (!folder) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'Folder not found.' });
      return;
    }

    if (folder.isSystemRoot) {
      res.status(403).json({
        error: 'SYSTEM_FOLDER_LOCKED',
        message: 'Permanent root categories cannot be deleted.',
      });
      return;
    }

    const now = new Date();
    const revision = await withOptionalTransaction(async (session) => {
      const updatedAccount = await AccountModel.findOneAndUpdate(
        { accountId },
        { $inc: { vaultRevision: 1 } },
        { returnDocument: 'after', session }
      );
      const rev = updatedAccount?.vaultRevision ?? 1;

      await VaultFolderModel.updateOne(
        { accountId, folderId },
        { $set: { isDeleted: true, deletedAt: now, revision: rev } },
        { session }
      );

      await VaultFolderModel.updateMany(
        { accountId, parentFolderId: folderId, isDeleted: false },
        { $set: { parentFolderId: folder.parentFolderId ?? null, revision: rev } },
        { session }
      );

      await VaultEntryModel.updateMany(
        { accountId, folderId, isDeleted: false },
        { $set: { folderId: null, revision: rev } },
        { session }
      );

      await VaultFileModel.updateMany(
        { accountId, folderId, isDeleted: false },
        { $set: { folderId: folder.parentFolderId ?? null } },
        { session }
      );

      return rev;
    });

    res.json({ ok: true, vaultRevision: revision, folderId });
  });

  // Create Entry
  router.post('/entries', async (req: AuthenticatedRequest, res) => {
    const accountId = req.accountId!;
    const idemKey = req.header('idempotency-key');
    if (await checkIdempotency(accountId, idemKey, res)) return;

    const parsed = z
      .object({
        entryId: z.string().uuid().optional(),
        folderId: z.string().uuid().nullable().default(null),
        isFavorite: z.boolean().default(false),
        ciphertext: z.string().min(1).max(65536),
        iv: z.string().min(12).max(128),
        cryptoVersion: z.number().int().min(1).max(10).default(1),
      })
      .safeParse(req.body);

    if (!parsed.success) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Invalid entry payload.' });
      return;
    }

    // Prevent cross-account folder references
    if (parsed.data.folderId) {
      const folderExists = await VaultFolderModel.exists({
        accountId,
        folderId: parsed.data.folderId,
        isDeleted: false,
      });
      if (!folderExists) {
        res.status(400).json({ error: 'INVALID_FOLDER', message: 'Referenced folder does not exist.' });
        return;
      }
    }

    const entryId = parsed.data.entryId ?? randomUuid();
    const revision = await nextAccountRevision(accountId);

    const entry = await VaultEntryModel.create({
      entryId,
      accountId,
      folderId: parsed.data.folderId,
      isFavorite: parsed.data.isFavorite,
      isTrashed: false,
      trashedAt: null,
      ciphertext: parsed.data.ciphertext,
      iv: parsed.data.iv,
      cryptoVersion: parsed.data.cryptoVersion,
      revision,
      isDeleted: false,
      deletedAt: null,
    });

    const body = {
      vaultRevision: revision,
      entry: {
        entryId: entry.entryId,
        folderId: entry.folderId,
        isFavorite: entry.isFavorite,
        isTrashed: entry.isTrashed,
        trashedAt: entry.trashedAt,
        ciphertext: entry.ciphertext,
        iv: entry.iv,
        cryptoVersion: entry.cryptoVersion,
        revision: entry.revision,
        isDeleted: entry.isDeleted,
        createdAt: entry.createdAt,
        updatedAt: entry.updatedAt,
      },
    };

    await saveIdempotency(accountId, idemKey, 201, body);
    res.status(201).json(body);
  });

  // Update Entry (edit, move folder, favorite, trash, restore) with conflict detection
  router.patch('/entries/:entryId', async (req: AuthenticatedRequest, res) => {
    const accountId = req.accountId!;
    const entryId = String(req.params.entryId);

    const parsed = z
      .object({
        expectedRevision: z.number().int().min(1),
        folderId: z.string().uuid().nullable().optional(),
        isFavorite: z.boolean().optional(),
        isTrashed: z.boolean().optional(),
        ciphertext: z.string().min(1).max(65536).optional(),
        iv: z.string().min(12).max(128).optional(),
      })
      .safeParse(req.body);

    if (!parsed.success) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Invalid entry update payload.' });
      return;
    }

    const existing = await VaultEntryModel.findOne({ accountId, entryId });
    if (!existing || existing.isDeleted) {
      res.status(409).json({
        error: 'CONFLICT_DELETED',
        message: 'Entry was permanently deleted on another device.',
      });
      return;
    }

    if (existing.revision !== parsed.data.expectedRevision) {
      res.status(409).json({
        error: 'CONFLICT',
        message: 'Entry was modified on another device.',
        serverRecord: {
          entryId: existing.entryId,
          folderId: existing.folderId,
          isFavorite: existing.isFavorite,
          isTrashed: existing.isTrashed,
          trashedAt: existing.trashedAt,
          ciphertext: existing.ciphertext,
          iv: existing.iv,
          cryptoVersion: existing.cryptoVersion,
          revision: existing.revision,
          isDeleted: existing.isDeleted,
          createdAt: existing.createdAt,
          updatedAt: existing.updatedAt,
        },
      });
      return;
    }

    if (parsed.data.folderId !== undefined && parsed.data.folderId !== null) {
      const folderExists = await VaultFolderModel.exists({
        accountId,
        folderId: parsed.data.folderId,
        isDeleted: false,
      });
      if (!folderExists) {
        res.status(400).json({ error: 'INVALID_FOLDER', message: 'Referenced folder does not exist.' });
        return;
      }
    }

    const revision = await nextAccountRevision(accountId);
    if (parsed.data.folderId !== undefined) existing.folderId = parsed.data.folderId;
    if (parsed.data.isFavorite !== undefined) existing.isFavorite = parsed.data.isFavorite;
    if (parsed.data.isTrashed !== undefined) {
      existing.isTrashed = parsed.data.isTrashed;
      existing.trashedAt = parsed.data.isTrashed ? new Date() : null;
    }
    if (parsed.data.ciphertext && parsed.data.iv) {
      existing.ciphertext = parsed.data.ciphertext;
      existing.iv = parsed.data.iv;
    }
    existing.revision = revision;
    await existing.save();

    res.json({
      vaultRevision: revision,
      entry: {
        entryId: existing.entryId,
        folderId: existing.folderId,
        isFavorite: existing.isFavorite,
        isTrashed: existing.isTrashed,
        trashedAt: existing.trashedAt,
        ciphertext: existing.ciphertext,
        iv: existing.iv,
        cryptoVersion: existing.cryptoVersion,
        revision: existing.revision,
        isDeleted: existing.isDeleted,
        createdAt: existing.createdAt,
        updatedAt: existing.updatedAt,
      },
    });
  });

  // Permanently Delete Entry (creates deletion tombstone)
  router.delete('/entries/:entryId', async (req: AuthenticatedRequest, res) => {
    const accountId = req.accountId!;
    const entryId = String(req.params.entryId);

    const existing = await VaultEntryModel.findOne({ accountId, entryId, isDeleted: false });
    if (!existing) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'Entry not found.' });
      return;
    }

    const revision = await nextAccountRevision(accountId);
    existing.isDeleted = true;
    existing.deletedAt = new Date();
    existing.revision = revision;
    await existing.save();

    res.json({ ok: true, vaultRevision: revision, entryId });
  });

  // Empty Trash (permanently deletes all trashed entries for authenticated user)
  router.post('/trash/empty', async (req: AuthenticatedRequest, res) => {
    const accountId = req.accountId!;
    const now = new Date();
    const revision = await nextAccountRevision(accountId);

    const result = await VaultEntryModel.updateMany(
      { accountId, isTrashed: true, isDeleted: false },
      { $set: { isDeleted: true, deletedAt: now, revision } }
    );

    res.json({
      ok: true,
      vaultRevision: revision,
      deletedCount: result.modifiedCount,
    });
  });

  // Encrypted Files: List metadata (authenticated, user-isolated, no public URLs)
  router.get('/files', async (req: AuthenticatedRequest, res) => {
    const accountId = req.accountId!;
    const files = await VaultFileModel.find({ accountId, isDeleted: false })
      .select('-dataCiphertext -dataIv')
      .sort({ createdAt: -1 })
      .lean();

    res.json({
      files: files.map((f) => ({
        fileId: f.fileId,
        folderId: f.folderId,
        metaCiphertext: f.metaCiphertext,
        metaIv: f.metaIv,
        cryptoVersion: f.cryptoVersion,
        encryptedSizeBytes: f.encryptedSizeBytes,
        createdAt: f.createdAt,
        updatedAt: f.updatedAt,
      })),
    });
  });

  // Encrypted Files: Upload
  router.post('/files', async (req: AuthenticatedRequest, res) => {
    const accountId = req.accountId!;
    const parsed = z
      .object({
        fileId: z.string().uuid().optional(),
        folderId: z.string().uuid().nullable().default(null),
        metaCiphertext: z.string().min(1).max(8192),
        metaIv: z.string().min(12).max(128),
        dataCiphertext: z.string().min(1).max(8_000_000),
        dataIv: z.string().min(12).max(128),
        cryptoVersion: z.number().int().min(1).max(10).default(1),
      })
      .safeParse(req.body);

    if (!parsed.success) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Invalid encrypted file payload.' });
      return;
    }

    if (parsed.data.folderId) {
      const folderExists = await VaultFolderModel.exists({
        accountId,
        folderId: parsed.data.folderId,
        isDeleted: false,
      });
      if (!folderExists) {
        res.status(400).json({ error: 'INVALID_FOLDER', message: 'Referenced folder does not exist.' });
        return;
      }
    }

    const fileId = parsed.data.fileId ?? randomUuid();
    const file = await VaultFileModel.create({
      fileId,
      accountId,
      folderId: parsed.data.folderId,
      metaCiphertext: parsed.data.metaCiphertext,
      metaIv: parsed.data.metaIv,
      dataCiphertext: parsed.data.dataCiphertext,
      dataIv: parsed.data.dataIv,
      cryptoVersion: parsed.data.cryptoVersion,
      encryptedSizeBytes: parsed.data.dataCiphertext.length,
      isDeleted: false,
      deletedAt: null,
    });

    res.status(201).json({
      file: {
        fileId: file.fileId,
        folderId: file.folderId,
        metaCiphertext: file.metaCiphertext,
        metaIv: file.metaIv,
        cryptoVersion: file.cryptoVersion,
        encryptedSizeBytes: file.encryptedSizeBytes,
        createdAt: file.createdAt,
        updatedAt: file.updatedAt,
      },
    });
  });

  // Encrypted Files: Authenticated Download (returns encrypted payload for client-side decryption)
  router.get('/files/:fileId', async (req: AuthenticatedRequest, res) => {
    const accountId = req.accountId!;
    const fileId = String(req.params.fileId);

    const file = await VaultFileModel.findOne({ accountId, fileId, isDeleted: false }).lean();
    if (!file) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'File not found.' });
      return;
    }

    res.json({
      file: {
        fileId: file.fileId,
        folderId: file.folderId,
        metaCiphertext: file.metaCiphertext,
        metaIv: file.metaIv,
        dataCiphertext: file.dataCiphertext,
        dataIv: file.dataIv,
        cryptoVersion: file.cryptoVersion,
        encryptedSizeBytes: file.encryptedSizeBytes,
        createdAt: file.createdAt,
        updatedAt: file.updatedAt,
      },
    });
  });

  // Encrypted Files: Delete
  router.delete('/files/:fileId', async (req: AuthenticatedRequest, res) => {
    const accountId = req.accountId!;
    const fileId = String(req.params.fileId);

    const file = await VaultFileModel.findOne({ accountId, fileId, isDeleted: false });
    if (!file) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'File not found.' });
      return;
    }

    file.isDeleted = true;
    file.deletedAt = new Date();
    file.dataCiphertext = '';
    await file.save();

    res.json({ ok: true, fileId });
  });

  return router;
}
