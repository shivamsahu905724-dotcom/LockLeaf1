import { isBrevoConfigured, type ServerConfig } from '../config/env.js';

export class BrevoError extends Error {
  readonly code: 'BREVO_NOT_CONFIGURED' | 'BREVO_RATE_LIMITED' | 'BREVO_REJECTED' | 'BREVO_TIMEOUT';
  readonly statusCode: number;

  constructor(
    code: 'BREVO_NOT_CONFIGURED' | 'BREVO_RATE_LIMITED' | 'BREVO_REJECTED' | 'BREVO_TIMEOUT',
    message: string,
    statusCode = 503
  ) {
    super(message);
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface BrevoSendResult {
  deliveryStatus: 'accepted';
  messageId: string | null;
}

export interface SendTemplateEmailInput {
  toEmail: string;
  toName?: string;
  templateId: number;
  params: Record<string, string | number>;
  idempotencyKey: string;
}

export async function sendBrevoTemplateEmail(
  config: ServerConfig,
  input: SendTemplateEmailInput
): Promise<BrevoSendResult> {
  if (!isBrevoConfigured(config)) {
    throw new BrevoError(
      'BREVO_NOT_CONFIGURED',
      'Email delivery service is not configured.',
      503
    );
  }

  const payload = {
    sender: {
      name: config.brevo.senderName,
      email: config.brevo.senderEmail,
    },
    to: [
      {
        email: input.toEmail,
        ...(input.toName ? { name: input.toName } : {}),
      },
    ],
    templateId: input.templateId,
    params: input.params,
  };

  let lastError: unknown = null;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const response = await fetch('https://api.brevo.com/v3/smtp/email', {
        method: 'POST',
        headers: {
          'api-key': config.brevo.apiKey,
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'Idempotency-Key': input.idempotencyKey,
        },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(config.brevo.timeoutMs),
      });

      if (response.status === 429) {
        throw new BrevoError(
          'BREVO_RATE_LIMITED',
          'Email provider rate limit reached. Please retry shortly.',
          503
        );
      }

      if (response.status >= 500) {
        lastError = new BrevoError(
          'BREVO_REJECTED',
          'Email provider temporarily unavailable.',
          503
        );
        continue;
      }

      if (!response.ok) {
        throw new BrevoError(
          'BREVO_REJECTED',
          'Email provider rejected the request.',
          502
        );
      }

      const data = (await response.json().catch(() => ({}))) as { messageId?: string };
      return {
        deliveryStatus: 'accepted',
        messageId: data.messageId ?? null,
      };
    } catch (err) {
      if (err instanceof BrevoError) {
        if (err.code === 'BREVO_RATE_LIMITED' || err.code === 'BREVO_REJECTED') {
          if (attempt === 1 || err.code === 'BREVO_RATE_LIMITED') throw err;
        }
        lastError = err;
        continue;
      }
      if (err instanceof DOMException && err.name === 'TimeoutError') {
        lastError = new BrevoError('BREVO_TIMEOUT', 'Email provider request timed out.', 504);
        continue;
      }
      lastError = new BrevoError('BREVO_REJECTED', 'Failed to reach email provider.', 503);
    }
  }

  throw lastError instanceof BrevoError
    ? lastError
    : new BrevoError('BREVO_REJECTED', 'Email delivery failed.', 503);
}
