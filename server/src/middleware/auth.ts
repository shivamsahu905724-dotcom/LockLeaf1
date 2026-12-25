import type { NextFunction, Request, Response } from 'express';
import { SessionModel, type SessionDocument } from '../models/Auth.js';
import { sha256Hex } from '../utils/crypto.js';

export const WEB_SESSION_COOKIE = 'lockleaf_session';
export const WEB_CSRF_COOKIE = 'lockleaf_csrf';

export interface AuthenticatedRequest extends Request {
  session?: SessionDocument;
  accountId?: string;
}

export async function requireAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const authHeader = req.header('authorization');
  let rawToken: string | undefined;
  let viaCookie = false;

  if (authHeader && authHeader.startsWith('Bearer ')) {
    rawToken = authHeader.slice(7).trim();
  } else if (req.cookies?.[WEB_SESSION_COOKIE]) {
    rawToken = String(req.cookies[WEB_SESSION_COOKIE]);
    viaCookie = true;
  }

  if (!rawToken) {
    res.status(401).json({ error: 'AUTH_REQUIRED', message: 'Authentication required.' });
    return;
  }

  const tokenHash = sha256Hex(rawToken);
  const now = new Date();
  const session = await SessionModel.findOne({
    tokenHash,
    revoked: false,
    expiresAt: { $gt: now },
  });

  if (!session) {
    res.status(401).json({ error: 'SESSION_INVALID', message: 'Session is invalid or expired.' });
    return;
  }

  // Enforce CSRF protection on state-changing requests authenticated via cookie
  if (viaCookie && !['GET', 'HEAD', 'OPTIONS'].includes(req.method.toUpperCase())) {
    const csrfHeader = req.header('x-csrf-token');
    if (!csrfHeader || csrfHeader !== session.csrfToken) {
      res.status(403).json({ error: 'CSRF_INVALID', message: 'Invalid CSRF token.' });
      return;
    }
  }

  req.session = session;
  req.accountId = session.accountId;
  next();
}
