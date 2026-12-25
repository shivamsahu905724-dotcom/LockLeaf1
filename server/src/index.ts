import mongoose from 'mongoose';
import { createApp } from './app.js';
import { loadConfig } from './config/env.js';

async function main() {
  const config = loadConfig();

  if (!config.mongodbUri) {
    console.error('MONGODB_URI is required in server environment.');
    process.exit(1);
  }
  if (!config.sessionSecret || !config.otpHmacKey) {
    console.error('SESSION_SECRET and OTP_HMAC_KEY are required in server environment.');
    process.exit(1);
  }

  await mongoose.connect(config.mongodbUri);
  console.log('Connected to MongoDB');

  const app = createApp(config);
  app.listen(config.port, () => {
    console.log(`Lockleaf API listening on port ${config.port}`);
  });
}

main().catch((err) => {
  console.error('Failed to start Lockleaf server:', err);
  process.exit(1);
});
