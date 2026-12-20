try {
  require('dotenv').config();
} catch (_) {
  // Render injects environment variables directly into process.env
}

const path = require('path');
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { Pool } = require('pg');
const sgMail = require('@sendgrid/mail');
const { createLoginConnectionGuard } = require('./security/connectionGuard');
const { ASSET_CONFIG, STARTER_CRYPTO_ASSETS, getAssetConfig } = require('./config/assets');

const app = express();
app.set('trust proxy', 1); // Accurate req.ip behind Render's reverse proxy
const PORT = process.env.PORT || 10000;

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error('FATAL: JWT_SECRET is missing or too short (min 32 chars).');
  process.exit(1);
}

const AUTO_FREEZE_NGN_MINOR = Number(process.env.AUTO_FREEZE_NGN_MINOR || 100000000); // ₦1,000,000.00
const AUTO_FREEZE_USDT_MINOR = Number(process.env.AUTO_FREEZE_USDT_MINOR || 500000); // $5,000.00 (at 1e2)
const SESSION_IDLE_MS = Number(process.env.SESSION_IDLE_MS || 5 * 60 * 1000); // 5 minutes

if (process.env.SENDGRID_API_KEY) {
  sgMail.setApiKey(process.env.SENDGRID_API_KEY);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl:
    process.env.DATABASE_URL && process.env.DATABASE_URL.includes('localhost')
      ? false
      : { rejectUnauthorized: false },
});

const loginConnectionGuard = createLoginConnectionGuard({ pool });

const DEFAULT_ORIGINS = [
  'https://nikofy.ng',
  'https://www.nikofy.ng',
  'http://localhost:3000',
  'http://localhost:5173',
];
const envOrigins = String(process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);
const allowedOrigins = new Set(envOrigins.length ? envOrigins : DEFAULT_ORIGINS);

app.use(
  cors({
    origin(origin, callback) {
      if (!origin) return callback(null, true);
      if (allowedOrigins.has(origin)) return callback(null, true);
      return callback(new Error(`CORS blocked for origin: ${origin}`));
    },
    credentials: true,
  })
);

app.use((err, req, res, next) => {
  if (err && String(err.message || '').startsWith('CORS blocked')) {
    return res.status(403).json({ ok: false, error: 'Origin not allowed by CORS policy.' });
  }
  return next(err);
});

app.use(express.json({ limit: '15mb' }));

// Baseline HTTP security headers
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (req.secure || req.headers['x-forwarded-proto'] === 'https') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  next();
});

// Lightweight IP + route rate limiter
const RATE_BUCKETS = new Map();

function createRateLimiter({ windowMs, max, keyPrefix }) {
  return (req, res, next) => {
    const ip = String(req.headers['x-forwarded-for'] || req.ip || 'unknown').split(',')[0].trim();
    const bucketKey = `${keyPrefix}:${ip}`;
    const now = Date.now();
    const entry = RATE_BUCKETS.get(bucketKey);

    if (!entry || entry.resetAt <= now) {
      RATE_BUCKETS.set(bucketKey, { count: 1, resetAt: now + windowMs });
      return next();
    }

    if (entry.count >= max) {
      const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      return res.status(429).json({ ok: false, error: 'Too many requests. Please wait and try again.' });
    }

    entry.count += 1;
    return next();
  };
}

const authLimiter = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 30, keyPrefix: 'auth' });
const adminUnlockLimiter = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 15, keyPrefix: 'admin-unlock' });
const moneyLimiter = createRateLimiter({ windowMs: 60 * 1000, max: 20, keyPrefix: 'money' });
const supportChatLimiter = createRateLimiter({ windowMs: 60 * 1000, max: 25, keyPrefix: 'support-chat' });

// Base64 image payload guards
const MAX_IMAGE_CHARS = 2_500_000; // ~1.8 MB base64 string cap

function validateImagePayload(img, label) {
  if (!img) return null;
  if (typeof img !== 'string' || img.length > MAX_IMAGE_CHARS) {
    return `${label} is too large or invalid.`;
  }
  const isDataUrl = /^data:image\/(png|jpe?g|webp);base64,[A-Za-z0-9+/=]+$/i.test(img.trim());
  if (!isDataUrl) {
    return `${label} must be a valid PNG, JPEG, or WebP image.`;
  }
  return null;
}

function hashRequestBody(body) {
  return crypto
    .createHash('sha256')
    .update(JSON.stringify(body || {}))
    .digest('hex');
}

function hashOtpCode(code) {
  return crypto
    .createHmac('sha256', JWT_SECRET)
    .update(String(code || '').trim())
    .digest('hex');
}

// Idempotency middleware with body-hash check and strict JWT validation
app.use(async (req, res, next) => {
  const key = String(req.headers['idempotency-key'] || '').trim().slice(0, 120);
  if (req.method !== 'POST' || !key) return next();

  const authHeader = String(req.headers.authorization || '');
  const tok = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  let userId = null;
  if (tok) {
    try {
      userId = jwt.verify(tok, JWT_SECRET).userId;
    } catch (_) {
      return res.status(401).json({ ok: false, error: 'Invalid or expired session token.' });
    }
  }
  if (!userId) return next();

  const pathName = req.path.slice(0, 160);
  const bodyHash = hashRequestBody(req.body);

  try {
    const ins = await pool.query(
      `INSERT INTO idempotency_keys (user_id, idem_key, path, response_json)
       VALUES ($1, $2, $3, $4::jsonb)
       ON CONFLICT DO NOTHING
       RETURNING 1`,
      [userId, key, pathName, JSON.stringify({ __inflight: true, __bodyHash: bodyHash })]
    );

    if (!ins.rowCount) {
      const { rows } = await pool.query(
        `SELECT status_code, response_json
         FROM idempotency_keys
         WHERE user_id = $1 AND idem_key = $2 AND path = $3`,
        [userId, key, pathName]
      );
      const stored = rows[0]?.response_json;
      if (stored && stored.__bodyHash && stored.__bodyHash !== bodyHash) {
        return res.status(422).json({
          ok: false,
          error: 'Idempotency-Key reused with a different request payload.',
        });
      }
      if (stored && !stored.__inflight) {
        const cleanBody = { ...stored };
        delete cleanBody.__bodyHash;
        return res.status(rows[0].status_code || 200).json(cleanBody);
      }
      return res.status(409).json({ ok: false, error: 'This request is already being processed.' });
    }

    const origJson = res.json.bind(res);
    res.json = (body) => {
      const q = res.statusCode >= 400
        ? pool.query(
            `DELETE FROM idempotency_keys WHERE user_id = $1 AND idem_key = $2 AND path = $3`,
            [userId, key, pathName]
          )
        : pool.query(
            `UPDATE idempotency_keys
             SET status_code = $4, response_json = $5::jsonb
             WHERE user_id = $1 AND idem_key = $2 AND path = $3`,
            [userId, key, pathName, res.statusCode, JSON.stringify({ ...body, __bodyHash: bodyHash })]
          );
      q.catch(() => {});
      return origJson(body);
    };
    return next();
  } catch (_) {
    return next();
  }
});

// ============================================================================
// DATABASE INITIALIZATION & SAFE SCHEMA MIGRATIONS
// ============================================================================
async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      email VARCHAR(255) UNIQUE NOT NULL,
      phone VARCHAR(40),
      username VARCHAR(64) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      pin_hash TEXT,
      passcode_hash TEXT,
      kyc_tier VARCHAR(20) NOT NULL DEFAULT 'TIER_1',
      kyc_status VARCHAR(32) NOT NULL DEFAULT 'Unverified',
      kyc_id_number VARCHAR(32),
      account_status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE',
      date_of_birth VARCHAR(32),
      totp_enabled BOOLEAN NOT NULL DEFAULT FALSE,
      totp_secret VARCHAR(128),
      token_version INTEGER NOT NULL DEFAULT 0,
      last_active_at TIMESTAMPTZ,
      created_at TIMESTAMP NOT NULL DEFAULT NOW()
    );

    ALTER TABLE users ADD COLUMN IF NOT EXISTS phone VARCHAR(40);
    ALTER TABLE users ADD COLUMN IF NOT EXISTS pin_hash TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS passcode_hash TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS kyc_tier VARCHAR(20) NOT NULL DEFAULT 'TIER_1';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS kyc_status VARCHAR(32) NOT NULL DEFAULT 'Unverified';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS kyc_id_number VARCHAR(32);
    ALTER TABLE users ADD COLUMN IF NOT EXISTS account_status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS date_of_birth VARCHAR(32);
    ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enabled BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret VARCHAR(128);
    ALTER TABLE users ADD COLUMN IF NOT EXISTS token_version INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS last_active_at TIMESTAMPTZ;

    CREATE TABLE IF NOT EXISTS security_connection_blocks (
      id BIGSERIAL PRIMARY KEY,
      incident_id TEXT UNIQUE NOT NULL,
      ip_address TEXT NOT NULL,
      user_agent TEXT,
      provider TEXT NOT NULL,
      reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
      fraud_score INTEGER NOT NULL DEFAULT 0,
      path TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS support_tickets (
      id BIGSERIAL PRIMARY KEY,
      ticket_id VARCHAR(32) UNIQUE NOT NULL,
      user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
      user_email VARCHAR(255),
      category VARCHAR(40) NOT NULL DEFAULT 'GENERAL',
      language_mode VARCHAR(16) NOT NULL DEFAULT 'PIDGIN',
      subject VARCHAR(160) NOT NULL,
      reference_code VARCHAR(120),
      ai_summary TEXT NOT NULL,
      transcript_json JSONB NOT NULL DEFAULT '[]'::jsonb,
      status VARCHAR(24) NOT NULL DEFAULT 'OPEN',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS support_tickets_created_idx
      ON support_tickets (created_at DESC, id DESC);

    CREATE TABLE IF NOT EXISTS wallets (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      asset VARCHAR(16) NOT NULL,
      balance_minor BIGINT NOT NULL DEFAULT 0,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(user_id, asset)
    );

    ALTER TABLE wallets ADD COLUMN IF NOT EXISTS asset VARCHAR(16);
    ALTER TABLE wallets ADD COLUMN IF NOT EXISTS balance_minor BIGINT NOT NULL DEFAULT 0;
    ALTER TABLE wallets ALTER COLUMN balance_minor DROP NOT NULL;
    ALTER TABLE wallets ADD COLUMN IF NOT EXISTS minor_unit BIGINT NOT NULL DEFAULT 0;
    ALTER TABLE wallets ALTER COLUMN minor_unit DROP NOT NULL;
    ALTER TABLE wallets ADD COLUMN IF NOT EXISTS currency VARCHAR(16);
    ALTER TABLE wallets ALTER COLUMN currency DROP NOT NULL;
    ALTER TABLE wallets ADD COLUMN IF NOT EXISTS network VARCHAR(32);
    ALTER TABLE wallets ALTER COLUMN network DROP NOT NULL;
    ALTER TABLE wallets ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

    DO $$ BEGIN
      IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'wallets' AND column_name = 'balance_minor' AND data_type <> 'bigint'
      ) THEN
        ALTER TABLE wallets
        ALTER COLUMN balance_minor TYPE BIGINT
        USING (
          CASE
            WHEN balance_minor::text ~ '^-?[0-9]+$' THEN balance_minor::text::bigint
            ELSE 0::bigint
          END
        );
      END IF;

      IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'wallets' AND column_name = 'minor_unit' AND data_type <> 'bigint'
      ) THEN
        ALTER TABLE wallets
        ALTER COLUMN minor_unit TYPE BIGINT
        USING (
          CASE
            WHEN minor_unit::text ~ '^-?[0-9]+$' THEN minor_unit::text::bigint
            ELSE 0::bigint
          END
        );
      END IF;
    END $$;

    UPDATE wallets
    SET asset = COALESCE(NULLIF(asset, ''), NULLIF(currency, ''), 'NGN'),
        currency = COALESCE(NULLIF(currency, ''), NULLIF(asset, ''), 'NGN'),
        network = COALESCE(NULLIF(network, ''), 'NATIVE'),
        balance_minor = COALESCE(balance_minor, minor_unit, 0::bigint),
        minor_unit = COALESCE(minor_unit, balance_minor, 0::bigint),
        updated_at = COALESCE(updated_at, NOW())
    WHERE asset IS NULL
       OR asset = ''
       OR currency IS NULL
       OR currency = ''
       OR network IS NULL
       OR network = ''
       OR balance_minor IS NULL
       OR minor_unit IS NULL;

    DELETE FROM wallets a
    USING wallets b
    WHERE a.id < b.id
      AND a.user_id = b.user_id
      AND a.asset = b.asset;

    CREATE UNIQUE INDEX IF NOT EXISTS wallets_user_asset_unique_idx
      ON wallets (user_id, asset);

    CREATE TABLE IF NOT EXISTS email_otps (
      id SERIAL PRIMARY KEY,
      email VARCHAR(255) NOT NULL,
      purpose VARCHAR(32) NOT NULL,
      code VARCHAR(16),
      code_hash TEXT,
      expires_at TIMESTAMP NOT NULL,
      used BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMP NOT NULL DEFAULT NOW()
    );

    ALTER TABLE email_otps ADD COLUMN IF NOT EXISTS purpose VARCHAR(32) NOT NULL DEFAULT 'LOGIN';
    ALTER TABLE email_otps ADD COLUMN IF NOT EXISTS code VARCHAR(16);
    ALTER TABLE email_otps ADD COLUMN IF NOT EXISTS code_hash TEXT;
    ALTER TABLE email_otps ALTER COLUMN code_hash DROP NOT NULL;
    ALTER TABLE email_otps ADD COLUMN IF NOT EXISTS expires_at TIMESTAMP;
    ALTER TABLE email_otps ADD COLUMN IF NOT EXISTS used BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE email_otps ADD COLUMN IF NOT EXISTS signup_json JSONB;
    ALTER TABLE email_otps ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE email_otps ADD COLUMN IF NOT EXISTS pw_verified BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS failed_logins INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS locked_until TIMESTAMPTZ;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS admin_failed INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS admin_locked_until TIMESTAMPTZ;

    ALTER TABLE users ADD COLUMN IF NOT EXISTS full_name VARCHAR(160);
    ALTER TABLE users ADD COLUMN IF NOT EXISTS country VARCHAR(80);
    ALTER TABLE users ADD COLUMN IF NOT EXISTS state VARCHAR(80);
    ALTER TABLE users ADD COLUMN IF NOT EXISTS city VARCHAR(80);

    CREATE TABLE IF NOT EXISTS idempotency_keys (
      user_id INTEGER NOT NULL,
      idem_key VARCHAR(120) NOT NULL,
      path VARCHAR(160) NOT NULL,
      status_code INTEGER,
      response_json JSONB,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (user_id, idem_key, path)
    );

    CREATE TABLE IF NOT EXISTS ledger_entries (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      reference VARCHAR(64) UNIQUE NOT NULL,
      entry_type VARCHAR(40) NOT NULL,
      title VARCHAR(120) NOT NULL,
      subtitle VARCHAR(200),
      amount_text VARCHAR(64) NOT NULL,
      numeric_ngn NUMERIC(18, 2) NOT NULL DEFAULT 0,
      status VARCHAR(24) NOT NULL DEFAULT 'COMPLETED',
      meta_json JSONB,
      created_at TIMESTAMP NOT NULL DEFAULT NOW()
    );

    ALTER TABLE ledger_entries ADD COLUMN IF NOT EXISTS subtitle VARCHAR(200);
    ALTER TABLE ledger_entries ADD COLUMN IF NOT EXISTS numeric_ngn NUMERIC(18, 2) NOT NULL DEFAULT 0;
    ALTER TABLE ledger_entries ADD COLUMN IF NOT EXISTS status VARCHAR(24) NOT NULL DEFAULT 'COMPLETED';
    ALTER TABLE ledger_entries ADD COLUMN IF NOT EXISTS meta_json JSONB;

    CREATE TABLE IF NOT EXISTS notifications (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      category VARCHAR(24) NOT NULL,
      title VARCHAR(140) NOT NULL,
      message TEXT NOT NULL,
      reference VARCHAR(64),
      meta_json JSONB,
      is_read BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS notifications_user_created_idx
      ON notifications (user_id, created_at DESC, id DESC);

    CREATE INDEX IF NOT EXISTS notifications_user_unread_idx
      ON notifications (user_id, is_read);

    CREATE TABLE IF NOT EXISTS gift_card_submissions (
      id SERIAL PRIMARY KEY,
      reference VARCHAR(64) UNIQUE NOT NULL,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      brand VARCHAR(32) NOT NULL,
      brand_name VARCHAR(80) NOT NULL,
      currency VARCHAR(12) NOT NULL,
      card_type VARCHAR(24) NOT NULL,
      face_value NUMERIC(14, 2) NOT NULL,
      rate_ngn NUMERIC(14, 2) NOT NULL,
      estimated_payout_ngn NUMERIC(16, 2) NOT NULL,
      card_code VARCHAR(160),
      card_image_data TEXT,
      status VARCHAR(32) NOT NULL DEFAULT 'PENDING_OFFLINE_REDEMPTION',
      created_at TIMESTAMP NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS earn_campaigns (
      id SERIAL PRIMARY KEY,
      title TEXT NOT NULL,
      status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE',
      prize_pool_ngn BIGINT NOT NULL DEFAULT 0,
      starts_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      ends_at TIMESTAMPTZ
    );

    CREATE TABLE IF NOT EXISTS earn_video_codes (
      id SERIAL PRIMARY KEY,
      campaign_id INTEGER NOT NULL REFERENCES earn_campaigns(id) ON DELETE CASCADE,
      video_title TEXT NOT NULL,
      youtube_url TEXT NOT NULL,
      secret_code VARCHAR(100) NOT NULL UNIQUE,
      xp_reward INTEGER NOT NULL CHECK (xp_reward > 0),
      is_active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS earn_participants (
      telegram_id BIGINT PRIMARY KEY,
      telegram_username VARCHAR(100),
      user_id INTEGER UNIQUE REFERENCES users(id) ON DELETE SET NULL,
      nikofy_username VARCHAR(64) NOT NULL UNIQUE,
      total_xp INTEGER NOT NULL DEFAULT 0 CHECK (total_xp >= 0),
      failed_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until TIMESTAMPTZ,
      joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS earn_redemptions (
      id SERIAL PRIMARY KEY,
      telegram_id BIGINT NOT NULL REFERENCES earn_participants(telegram_id) ON DELETE CASCADE,
      code_id INTEGER NOT NULL REFERENCES earn_video_codes(id) ON DELETE CASCADE,
      xp_awarded INTEGER NOT NULL CHECK (xp_awarded > 0),
      redeemed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (telegram_id, code_id)
    );
  `);
}

// ============================================================================
// BASE32 & RFC 6238 TOTP HELPERS
// ============================================================================
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function generateBase32Secret(bytesLen = 20) {
  const buf = crypto.randomBytes(bytesLen);
  let bits = 0;
  let value = 0;
  let out = '';
  for (let i = 0; i < buf.length; i++) {
    value = (value << 8) | buf[i];
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

function base32ToBuffer(secret) {
  const clean = String(secret || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

function generateHotp(secretBase32, counter) {
  const key = base32ToBuffer(secretBase32);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter), 0);
  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const codeInt =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(codeInt % 1000000).padStart(6, '0');
}

function verifyTotpToken(secretBase32, token, window = 1) {
  const cleanToken = String(token || '').trim();
  if (!/^[0-9]{6}$/.test(cleanToken) || !secretBase32) return false;
  const currentCounter = Math.floor(Date.now() / 1000 / 30);
  for (let delta = -window; delta <= window; delta++) {
    if (generateHotp(secretBase32, currentCounter + delta) === cleanToken) return true;
  }
  return false;
}

// ============================================================================
// SHARED WALLET, KYC, NOTIFICATION & SECURITY HELPERS
// ============================================================================
function makeRef(prefix) {
  return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 7).toUpperCase()}`;
}

function formatNgn(amount) {
  return '₦' + Number(amount || 0).toLocaleString('en-NG', {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  });
}

function formatActionTime(dateObj = new Date()) {
  return dateObj.toLocaleString('en-NG', {
    timeZone: 'Africa/Lagos',
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: true,
  });
}

function getAssetScale(asset) {
  return getAssetConfig(asset)?.scale || 100;
}

function toSafeMinor(amount, scale) {
  const num = Number(amount);
  if (!Number.isFinite(num) || num <= 0) return null;
  const minor = Math.round(num * scale);
  if (!Number.isSafeInteger(minor) || minor <= 0) return null;
  return minor;
}

// Cached quotes for the starter 9-coin set (refreshed via CoinGecko when available)
const QUOTE_CACHE = { expiresAt: 0, data: null };
const COINGECKO_IDS = {
  USDT: 'tether',
  USDC: 'usd-coin',
  BTC: 'bitcoin',
  ETH: 'ethereum',
  BNB: 'binancecoin',
  SOL: 'solana',
  TRX: 'tron',
  LTC: 'litecoin',
  DOGE: 'dogecoin',
};
const FALLBACK_USD_PRICES = {
  USDT: 1,
  USDC: 1,
  BTC: 95000,
  ETH: 3400,
  BNB: 680,
  SOL: 210,
  TRX: 0.25,
  LTC: 105,
  DOGE: 0.35,
};

async function getMarketQuotes() {
  const now = Date.now();
  if (QUOTE_CACHE.data && QUOTE_CACHE.expiresAt > now) {
    return QUOTE_CACHE.data;
  }

  const usdNgnRate = Number(process.env.USD_NGN_RATE || 1600);
  const usdPrices = { ...FALLBACK_USD_PRICES };

  try {
    const ids = Object.values(COINGECKO_IDS).join(',');
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const resp = await fetch(
      `https://api.coingecko.com/api/v3/simple/price?ids=${encodeURIComponent(ids)}&vs_currencies=usd`,
      { signal: controller.signal }
    );
    clearTimeout(timer);
    if (resp.ok) {
      const json = await resp.json();
      for (const [sym, cgId] of Object.entries(COINGECKO_IDS)) {
        const p = Number(json?.[cgId]?.usd);
        if (Number.isFinite(p) && p > 0) usdPrices[sym] = p;
      }
    }
  } catch (_) {
    // Keep fallback prices on network/rate-limit errors
  }

  const quotes = {};
  for (const sym of STARTER_CRYPTO_ASSETS) {
    const usd = usdPrices[sym] || 1;
    quotes[sym] = {
      symbol: sym,
      usd,
      ngn: Number((usd * usdNgnRate).toFixed(2)),
      networks: ASSET_CONFIG[sym]?.networks || [],
    };
  }

  QUOTE_CACHE.data = { usdNgnRate, quotes, updatedAt: new Date().toISOString() };
  QUOTE_CACHE.expiresAt = now + 60_000;
  return QUOTE_CACHE.data;
}

async function createNotification(
  dbOrClient,
  { userId, category, title, message, reference = null, meta = null, occurredAt = new Date() }
) {
  const timestamp = occurredAt instanceof Date ? occurredAt : new Date(occurredAt);
  const { rows } = await dbOrClient.query(
    `INSERT INTO notifications (user_id, category, title, message, reference, meta_json, is_read, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, FALSE, $7)
     RETURNING id, user_id, category, title, message, reference, meta_json, is_read, created_at`,
    [
      userId,
      String(category || 'GENERAL').toUpperCase(),
      String(title || '').slice(0, 140),
      String(message || ''),
      reference || null,
      meta ? JSON.stringify(meta) : null,
      timestamp,
    ]
  );
  return rows[0];
}

async function ensureDefaultWallets(client, userId) {
  const assets = ['NGN', ...STARTER_CRYPTO_ASSETS];
  for (const asset of assets) {
    await client.query(
      `INSERT INTO wallets (user_id, asset, currency, network, balance_minor, minor_unit, updated_at)
       VALUES ($1, $2, $2, 'NATIVE', 0, 0, NOW())
       ON CONFLICT (user_id, asset) DO NOTHING`,
      [userId, asset]
    );
  }
}

async function lockWalletsDeterministic(client, locks) {
  const seen = new Set();
  const normalized = [];
  for (const l of locks) {
    const userId = Number(l.userId);
    const asset = String(l.asset || '').trim().toUpperCase();
    if (!Number.isInteger(userId) || userId <= 0 || !asset) continue;
    const key = `${userId}:${asset}`;
    if (seen.has(key)) continue;
    seen.add(key);
    normalized.push({ userId, asset, key });
  }
  normalized.sort((a, b) => (a.userId - b.userId) || a.asset.localeCompare(b.asset));

  const map = new Map();
  for (const l of normalized) {
    const { rows } = await client.query(
      `SELECT COALESCE(balance_minor, minor_unit, 0)::bigint AS balance_minor
       FROM wallets
       WHERE user_id = $1 AND UPPER(asset) = $2
       FOR UPDATE`,
      [l.userId, l.asset]
    );
    if (!rows.length) {
      throw new Error(`Wallet not found for user ${l.userId} (${l.asset}).`);
    }
    map.set(l.key, Number(rows[0].balance_minor));
  }
  return map;
}

async function setWalletBalanceMinor(client, userId, asset, deltaMinor) {
  const cleanAsset = String(asset || '').trim().toUpperCase();
  const delta = Number(deltaMinor);
  if (!cleanAsset || !Number.isSafeInteger(delta) || delta === 0) {
    return { rowCount: 0, rows: [] };
  }

  return client.query(
    `UPDATE wallets
     SET balance_minor = COALESCE(balance_minor, minor_unit, 0) + $1,
         minor_unit = COALESCE(balance_minor, minor_unit, 0) + $1,
         updated_at = NOW()
     WHERE user_id = $2
       AND UPPER(asset) = $3
       AND (COALESCE(balance_minor, minor_unit, 0) + $1) >= 0
     RETURNING balance_minor`,
    [delta, userId, cleanAsset]
  );
}

async function getUserWallets(client, userId) {
  const { rows } = await client.query(
    `SELECT COALESCE(NULLIF(asset, ''), NULLIF(currency, ''), 'NGN') AS asset,
            COALESCE(balance_minor, minor_unit, 0) AS balance_minor
     FROM wallets WHERE user_id = $1 ORDER BY asset ASC`,
    [userId]
  );
  return rows.map((r) => {
    const minor = Number(r.balance_minor || 0);
    const cfg = getAssetConfig(r.asset);
    const scale = cfg?.scale || 100;
    const decimals = cfg?.decimals ?? 2;
    return {
      asset: r.asset,
      balanceMinor: minor,
      availableBalanceMinor: minor,
      balance: Number((minor / scale).toFixed(decimals)),
    };
  });
}

async function applyAutoFreezeRules(client, userId) {
  const { rows } = await client.query(
    `SELECT kyc_tier, account_status FROM users WHERE id = $1`,
    [userId]
  );
  if (!rows.length) return { kycTier: 'TIER_1', accountStatus: 'ACTIVE' };

  const user = rows[0];
  if (user.kyc_tier === 'TIER_2') {
    await client.query(
      `UPDATE users SET account_status = 'ACTIVE' WHERE id = $1 AND account_status = 'FROZEN'`,
      [userId]
    );
    return { kycTier: 'TIER_2', accountStatus: 'ACTIVE' };
  }

  const { rows: wRows } = await client.query(
    `SELECT asset, balance_minor FROM wallets WHERE user_id = $1 AND asset IN ('NGN', 'USDT')`,
    [userId]
  );
  let ngnMinor = 0;
  let usdtMinor = 0;
  for (const w of wRows) {
    if (w.asset === 'NGN') ngnMinor = Number(w.balance_minor);
    if (w.asset === 'USDT') usdtMinor = Number(w.balance_minor);
  }

  if (ngnMinor > AUTO_FREEZE_NGN_MINOR || usdtMinor > AUTO_FREEZE_USDT_MINOR) {
    await client.query(`UPDATE users SET account_status = 'FROZEN' WHERE id = $1`, [userId]);
    return { kycTier: user.kyc_tier, accountStatus: 'FROZEN' };
  }

  return { kycTier: user.kyc_tier, accountStatus: user.account_status };
}

async function authRequired(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (!token) {
    return res.status(401).json({ ok: false, error: 'Authentication token required.' });
  }
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const { rows } = await pool.query(
      `SELECT id, token_version, account_status, last_active_at FROM users WHERE id = $1`,
      [payload.userId]
    );
    const u = rows[0];
    if (!u) {
      return res.status(401).json({ ok: false, error: 'Invalid or expired session token.' });
    }
    if (payload.tv !== undefined && Number(payload.tv) !== Number(u.token_version || 0)) {
      return res.status(401).json({
        ok: false,
        code: 'SESSION_REVOKED',
        error: 'Your account was signed in on another device or logged out. Please sign in again.',
      });
    }
    if (String(u.account_status || '').toUpperCase() === 'SUSPENDED') {
      return res.status(403).json({ ok: false, error: 'Account is suspended.' });
    }

    const now = Date.now();
    const lastActiveMs = u.last_active_at ? new Date(u.last_active_at).getTime() : now;
    if (u.last_active_at && now - lastActiveMs > SESSION_IDLE_MS) {
      return res.status(401).json({
        ok: false,
        code: 'SESSION_IDLE_TIMEOUT',
        error: 'Session expired after 5 minutes of inactivity. Please sign in again.',
      });
    }
    if (!u.last_active_at || now - lastActiveMs > 30_000) {
      pool.query(`UPDATE users SET last_active_at = NOW() WHERE id = $1`, [u.id]).catch(() => {});
    }

    req.userId = u.id;
    next();
  } catch (err) {
    return res.status(401).json({ ok: false, error: 'Invalid or expired session token.' });
  }
}

async function verifyPasscodeIfProvided(client, userId, passcode, required = false) {
  const { rows } = await client.query(
    `SELECT passcode_hash, pin_hash FROM users WHERE id = $1`,
    [userId]
  );
  const hash = rows[0]?.passcode_hash || rows[0]?.pin_hash;
  if (!hash) return !required;
  if (passcode === undefined || passcode === null || passcode === '') return !required;
  if (!/^[0-9]{4}$/.test(String(passcode).trim())) return false;
  return bcrypt.compare(String(passcode).trim(), hash);
}

async function verifyTotpRequirement(client, userId, totpCode, options = {}) {
  const { requireEvenIfDisabled = false } = options;
  const { rows } = await client.query(
    `SELECT totp_enabled, totp_secret FROM users WHERE id = $1`,
    [userId]
  );
  const u = rows[0];
  if (!u) return { ok: false, error: 'User not found.' };

  if (!u.totp_enabled && !requireEvenIfDisabled) return { ok: true };
  if (!u.totp_enabled && requireEvenIfDisabled) {
    return {
      ok: false,
      requiresTotp: true,
      requiresTotpSetup: true,
      error: 'Enable 6-digit Google Authenticator (2FA) first to perform this action.',
    };
  }
  if (!totpCode || !verifyTotpToken(u.totp_secret, totpCode, 1)) {
    return {
      ok: false,
      requiresTotp: true,
      requiresTotpSetup: false,
      error: 'Valid 6-digit Google Authenticator code required.',
    };
  }
  return { ok: true };
}

async function requireKycTier2(client, userId) {
  const { rows } = await client.query(
    `SELECT kyc_tier, kyc_status FROM users WHERE id = $1`,
    [userId]
  );
  const u = rows[0];
  if (!u) return { ok: false, error: 'User not found.' };
  if (u.kyc_tier !== 'TIER_2' || u.kyc_status !== 'Verified') {
    return {
      ok: false,
      requiresKycTier2: true,
      error: 'Tier 2 (NIN + selfie) KYC verification is required for external withdrawals.',
    };
  }
  return { ok: true };
}

// ============================================================================
// MARKETS & QUOTES
// ============================================================================
app.get('/api/markets/quotes', async (req, res) => {
  try {
    const market = await getMarketQuotes();
    return res.json({ ok: true, ...market, assets: STARTER_CRYPTO_ASSETS });
  } catch (err) {
    return res.status(500).json({ ok: false, error: 'Could not load market quotes.' });
  }
});

// ============================================================================
// IN-APP NOTIFICATIONS ENDPOINTS
// ============================================================================
app.get('/api/notifications', authRequired, async (req, res) => {
  const limit = Math.min(Math.max(Number(req.query?.limit || 50), 1), 200);
  const unreadOnly = String(req.query?.unreadOnly || '').toLowerCase() === 'true';

  try {
    const whereClause = unreadOnly ? 'WHERE user_id = $1 AND is_read = FALSE' : 'WHERE user_id = $1';
    const { rows } = await pool.query(
      `SELECT id, category, title, message, reference, meta_json, is_read, created_at
       FROM notifications
       ${whereClause}
       ORDER BY created_at DESC, id DESC
       LIMIT $2`,
      [req.userId, limit]
    );

    const { rows: countRows } = await pool.query(
      `SELECT COUNT(*)::int AS unread_count
       FROM notifications
       WHERE user_id = $1 AND is_read = FALSE`,
      [req.userId]
    );

    return res.json({
      ok: true,
      notifications: rows,
      unreadCount: Number(countRows[0]?.unread_count || 0),
    });
  } catch (err) {
    console.error('/api/notifications error:', err);
    return res.status(500).json({ ok: false, error: 'Failed to load notifications.' });
  }
});

app.patch('/api/notifications/:id/read', authRequired, async (req, res) => {
  const notifId = Number(req.params.id);
  if (!Number.isInteger(notifId) || notifId <= 0) {
    return res.status(400).json({ ok: false, error: 'Valid notification ID required.' });
  }

  try {
    const { rows } = await pool.query(
      `UPDATE notifications
       SET is_read = TRUE
       WHERE id = $1 AND user_id = $2
       RETURNING id, category, title, message, reference, meta_json, is_read, created_at`,
      [notifId, req.userId]
    );
    if (!rows.length) {
      return res.status(404).json({ ok: false, error: 'Notification not found.' });
    }
    return res.json({ ok: true, notification: rows[0] });
  } catch (err) {
    console.error('/api/notifications/:id/read error:', err);
    return res.status(500).json({ ok: false, error: 'Could not mark notification as read.' });
  }
});

app.patch('/api/notifications/read-all', authRequired, async (req, res) => {
  try {
    const { rowCount } = await pool.query(
      `UPDATE notifications
       SET is_read = TRUE
       WHERE user_id = $1 AND is_read = FALSE`,
      [req.userId]
    );
    return res.json({ ok: true, updatedCount: rowCount || 0 });
  } catch (err) {
    console.error('/api/notifications/read-all error:', err);
    return res.status(500).json({ ok: false, error: 'Could not mark notifications as read.' });
  }
});

// ============================================================================
// HEALTH, SESSION & LEDGER
// ============================================================================
app.get('/api/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    return res.json({
      ok: true,
      service: 'nikofy-backend',
      message: 'Nikofy.ng backend healthy',
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    return res.status(500).json({ ok: false, error: 'Database connection check failed.' });
  }
});

app.get('/api/me', authRequired, async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await ensureDefaultWallets(client, req.userId);
    const kycState = await applyAutoFreezeRules(client, req.userId);
    const { rows } = await client.query(
      `SELECT id, email, phone, username, kyc_tier, kyc_status, account_status,
              date_of_birth, totp_enabled, full_name, country, state, city, created_at,
              (passcode_hash IS NOT NULL OR pin_hash IS NOT NULL) AS has_passcode
       FROM users WHERE id = $1`,
      [req.userId]
    );
    if (!rows.length) {
      await client.query('ROLLBACK');
      return res.status(404).json({ ok: false, error: 'User not found.' });
    }
    const u = rows[0];
    const wallets = await getUserWallets(client, req.userId);
    await client.query('COMMIT');

    return res.json({
      ok: true,
      user: {
        id: u.id,
        email: u.email,
        phone: u.phone,
        username: u.username,
        kycTier: kycState.kycTier,
        kycStatus: u.kyc_status,
        accountStatus: kycState.accountStatus,
        dateOfBirth: u.date_of_birth,
        fullName: u.full_name,
        country: u.country,
        state: u.state,
        city: u.city,
        createdAt: u.created_at,
        totpEnabled: Boolean(u.totp_enabled),
        hasPasscode: Boolean(u.has_passcode),
      },
      wallets,
    });
  } catch (err) {
    await client.query('ROLLBACK');
    console.error('/api/me error:', err);
    return res.status(500).json({ ok: false, error: `Failed to load profile: ${err.message}` });
  } finally {
    client.release();
  }
});

app.get('/api/ledger', authRequired, async (req, res) => {
  const limit = Math.min(Math.max(Number(req.query?.limit || 100), 1), 300);
  try {
    const { rows } = await pool.query(
      `SELECT id, reference, entry_type AS type, title, subtitle, amount_text, numeric_ngn, status, meta_json, created_at
       FROM ledger_entries
       WHERE user_id = $1
       ORDER BY created_at DESC, id DESC
       LIMIT $2`,
      [req.userId, limit]
    );
    return res.json({ ok: true, entries: rows, transactions: rows });
  } catch (err) {
    console.error('/api/ledger error:', err);
    return res.status(500).json({ ok: false, error: 'Failed to fetch transaction history.' });
  }
});

// ============================================================================
// AUTH (REGISTER, LOGIN, LOGOUT & HASHED 6-DIGIT EMAIL OTP)
// ============================================================================
async function handleRegister(req, res) {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const phone = String(req.body?.phone || '').trim();
  const rawUser = String(req.body?.username || '').trim().replace(/^@+/, '').toLowerCase();
  const password = String(req.body?.password || '');

  if (!email || !email.includes('@') || password.length < 6) {
    return res.status(400).json({ ok: false, error: 'Valid email and 6+ character password required.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const existing = await client.query(`SELECT id FROM users WHERE LOWER(email) = $1`, [email]);
    if (existing.rows.length) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: 'An account with this email already exists. Please Sign In.' });
    }

    const baseHandle = (rawUser || email.split('@')[0]).replace(/[^a-z0-9_]/g, '').slice(0, 24) || 'nikofy_user';
    const taken = await client.query(`SELECT id FROM users WHERE LOWER(username) = $1`, [baseHandle]);
    const finalHandle = taken.rows.length ? `${baseHandle}_${crypto.randomInt(100, 999)}` : baseHandle;
    const pwHash = await bcrypt.hash(password, 10);

    const { rows } = await client.query(
      `INSERT INTO users (email, phone, username, password_hash, kyc_tier, kyc_status, account_status)
       VALUES ($1, $2, $3, $4, 'TIER_1', 'Unverified', 'ACTIVE')
       RETURNING id, email, phone, username, kyc_tier, kyc_status, account_status, totp_enabled`,
      [email, phone || null, finalHandle, pwHash]
    );
    await ensureDefaultWallets(client, rows[0].id);
    await client.query('COMMIT');
    return res.json({ ok: true, user: rows[0] });
  } catch (err) {
    await client.query('ROLLBACK');
    return res.status(500).json({ ok: false, error: `Registration failed: ${err.message}` });
  } finally {
    client.release();
  }
}

async function handleLogin(req, res) {
  const identifier = String(req.body?.identifier || req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  if (!identifier) {
    return res.status(400).json({ ok: false, error: 'Email or phone is required.' });
  }
  try {
    const { rows } = await pool.query(
      `SELECT id, email, phone, username, password_hash, kyc_tier, kyc_status, account_status, totp_enabled
       FROM users WHERE LOWER(email) = $1 OR phone = $1 LIMIT 1`,
      [identifier]
    );
    if (!rows.length) {
      return res.json({ ok: true, requiresOtp: true, pendingOtp: true });
    }
    const u = rows[0];
    if (u.password_hash && password) {
      const ok = await bcrypt.compare(password, u.password_hash);
      if (!ok) {
        return res.status(401).json({ ok: false, error: 'Incorrect password.' });
      }
    }
    return res.json({
      ok: true,
      requiresOtp: true,
      user: {
        id: u.id,
        email: u.email,
        phone: u.phone,
        username: u.username,
        kycTier: u.kyc_tier,
        kycStatus: u.kyc_status,
        accountStatus: u.account_status,
        totpEnabled: Boolean(u.totp_enabled),
      },
    });
  } catch (err) {
    return res.status(500).json({ ok: false, error: `Login check failed: ${err.message}` });
  }
}

async function handleSendOtp(req, res) {
  const email = String(req.body?.email || req.body?.identifier || '').trim().toLowerCase();
  const purpose = String(req.body?.purpose || 'LOGIN').toUpperCase();
  if (!email || !email.includes('@')) {
    return res.status(400).json({ ok: false, error: 'Valid email address is required.' });
  }

  const code = String(crypto.randomInt(100000, 1000000));
  const codeHash = hashOtpCode(code);
  const expiresAt = new Date(Date.now() + 10 * 60 * 1000);

  try {
    let signupJson = null;
    if (req.path.includes('/register/')) {
      const username = String(req.body?.username || '').trim().replace(/^@+/, '').toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 24);
      const password = String(req.body?.password || '');
      const fullName = String(req.body?.fullName || '').trim().slice(0, 160);
      if (!username || password.length < 6 || !fullName) {
        return res.status(400).json({ ok: false, error: 'Full name, username and a 6+ character password are required.' });
      }
      const dup = await pool.query(
        `SELECT (SELECT COUNT(*) FROM users WHERE LOWER(username) = $1) AS u,
                (SELECT COUNT(*) FROM users WHERE LOWER(email) = $2) AS e`,
        [username, email]
      );
      if (Number(dup.rows[0].u) > 0) {
        return res.status(409).json({ ok: false, error: `The username @${username} is already taken. Please choose another.` });
      }
      if (Number(dup.rows[0].e) > 0) {
        return res.status(409).json({ ok: false, error: 'An account with this email already exists. Please Sign In.' });
      }
      const clean = (v, n) => String(v || '').trim().slice(0, n) || null;
      signupJson = {
        username,
        fullName,
        passwordHash: await bcrypt.hash(password, 10),
        phone: clean(req.body?.phone, 40),
        dateOfBirth: clean(req.body?.dateOfBirth, 32),
        country: clean(req.body?.country, 80),
        state: clean(req.body?.state, 80),
        city: clean(req.body?.city, 80),
      };
    }

    await pool.query(
      `INSERT INTO email_otps (email, purpose, code, code_hash, expires_at, signup_json, pw_verified)
       VALUES ($1, $2, 'HASHED', $3, $4, $5, $6)`,
      [email, purpose, codeHash, expiresAt, signupJson ? JSON.stringify(signupJson) : null, req.pwVerified === true]
    );

    let emailSent = false;
    if (process.env.SENDGRID_API_KEY && process.env.SENDGRID_FROM_EMAIL) {
      try {
        await sgMail.send({
          to: email,
          from: process.env.SENDGRID_FROM_EMAIL,
          subject: `Nikofy.ng Verification Code: ${code}`,
          text: `Your 6-digit Nikofy.ng verification code is ${code}. It expires in 10 minutes.`,
          html: `<p>Your 6-digit <strong>Nikofy.ng</strong> verification code is <strong>${code}</strong>. It expires in 10 minutes.</p>`,
        });
        emailSent = true;
      } catch (mailErr) {
        console.error('SendGrid mail error:', mailErr);
      }
    }

    return res.json({
      ok: true,
      message: emailSent
        ? `6-digit verification code sent to ${email}.`
        : `6-digit verification code generated for ${email}.`,
      ...(process.env.NODE_ENV !== 'production' || !emailSent ? { devCode: code } : {}),
    });
  } catch (err) {
    console.error('OTP send error:', err);
    return res.status(500).json({ ok: false, error: 'Could not send verification OTP.' });
  }
}

async function handleVerifyOtp(req, res) {
  const email = String(req.body?.email || req.body?.identifier || '').trim().toLowerCase();
  const purpose = String(req.body?.purpose || 'LOGIN').toUpperCase();
  const code = String(req.body?.code || req.body?.otp || '').trim();
  const requestedUsername = String(req.body?.username || '').trim().replace(/^@+/, '').toLowerCase();
  const requestedPhone = String(req.body?.phone || '').trim();

  if (!email || !/^[0-9]{6}$/.test(code)) {
    return res.status(400).json({ ok: false, error: 'Email and 6-digit OTP code are required.' });
  }

  const expectedHash = hashOtpCode(code);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows: otpRows } = await client.query(
      `SELECT id, code, code_hash, attempts, signup_json, pw_verified FROM email_otps
       WHERE email = $1 AND purpose = $2 AND used = FALSE AND expires_at > NOW()
       ORDER BY id DESC LIMIT 1 FOR UPDATE`,
      [email, purpose]
    );
    if (!otpRows.length) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: 'Invalid or expired 6-digit OTP code.' });
    }

    const otp = otpRows[0];
    if (otp.attempts >= 5) {
      await client.query(`UPDATE email_otps SET used = TRUE WHERE id = $1`, [otp.id]);
      await client.query('COMMIT');
      return res.status(429).json({ ok: false, error: 'Too many incorrect attempts. Please request a new code.' });
    }

    const validOtp = otp.code_hash
      ? safeEqualPasscode(otp.code_hash, expectedHash)
      : safeEqualPasscode(otp.code, code);
    if (!validOtp) {
      await client.query(`UPDATE email_otps SET attempts = attempts + 1 WHERE id = $1`, [otp.id]);
      await client.query('COMMIT');
      return res.status(400).json({ ok: false, error: 'Invalid or expired 6-digit OTP code.' });
    }

    if (!otp.signup_json && !otp.pw_verified) {
      await client.query('ROLLBACK');
      return res.status(403).json({ ok: false, error: 'Please sign in with your email and password first.' });
    }

    await client.query(`UPDATE email_otps SET used = TRUE WHERE id = $1`, [otp.id]);

    let { rows: userRows } = await client.query(`SELECT * FROM users WHERE LOWER(email) = $1`, [email]);
    let user = userRows[0];

    const su = otp.signup_json || null;
    let isNewUser = false;
    if (!user && su) {
      const { rows: clash } = await client.query(`SELECT id FROM users WHERE LOWER(username) = $1 LIMIT 1`, [su.username]);
      if (clash.length) {
        await client.query('ROLLBACK');
        return res.status(409).json({ ok: false, error: `The username @${su.username} was just taken. Please choose another.` });
      }
      const { rows: created } = await client.query(
        `INSERT INTO users (email, phone, username, password_hash, full_name, date_of_birth, country, state, city, kyc_tier, kyc_status, account_status)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'TIER_1', 'Unverified', 'ACTIVE')
         RETURNING *`,
        [email, su.phone, su.username, su.passwordHash, su.fullName, su.dateOfBirth, su.country, su.state, su.city]
      );
      user = created[0];
      isNewUser = true;
    }

    if (!user) {
      const baseHandle =
        (requestedUsername || email.split('@')[0] || 'nikofy_user')
          .replace(/[^a-z0-9_]/g, '')
          .slice(0, 24) || 'nikofy_user';
      const { rows: handleTaken } = await client.query(
        `SELECT id FROM users WHERE LOWER(username) = $1 LIMIT 1`,
        [baseHandle]
      );
      const uniqueHandle = handleTaken.length ? `${baseHandle}_${crypto.randomInt(100, 999)}` : baseHandle;
      const randomPassHash = await bcrypt.hash(crypto.randomBytes(16).toString('hex'), 10);

      const { rows: created } = await client.query(
        `INSERT INTO users (email, phone, username, password_hash, kyc_tier, kyc_status, account_status)
         VALUES ($1, $2, $3, $4, 'TIER_1', 'Unverified', 'ACTIVE')
         RETURNING *`,
        [email, requestedPhone || null, uniqueHandle, randomPassHash]
      );
      user = created[0];
    }

    const { rows: bumpedRows } = await client.query(
      `UPDATE users
       SET token_version = COALESCE(token_version, 0) + 1,
           last_active_at = NOW()
       WHERE id = $1
       RETURNING token_version`,
      [user.id]
    );
    const nextTv = Number(bumpedRows[0]?.token_version ?? (Number(user.token_version || 0) + 1));

    await ensureDefaultWallets(client, user.id);
    const kycState = await applyAutoFreezeRules(client, user.id);
    const wallets = await getUserWallets(client, user.id);

    const loginTime = new Date();
    const { rows: recentLogin } = await client.query(
      `SELECT id FROM notifications
       WHERE user_id = $1
         AND category = 'LOGIN'
         AND created_at >= ($2::timestamptz - INTERVAL '10 seconds')
       LIMIT 1`,
      [user.id, loginTime.toISOString()]
    );
    let notification = null;
    if (!recentLogin.length) {
      notification = await createNotification(client, {
        userId: user.id,
        category: 'LOGIN',
        title: 'Successful Account Login',
        message: `You signed in to Nikofy.ng as @${user.username} on ${formatActionTime(loginTime)}.`,
        meta: {
          username: user.username,
          email: user.email,
          purpose,
          loggedInAt: loginTime.toISOString(),
        },
        occurredAt: loginTime,
      });
    }

    await client.query('COMMIT');

    if (isNewUser && process.env.SENDGRID_API_KEY && process.env.SENDGRID_FROM_EMAIL) {
      const first = String(user.full_name || user.username).split(/\s+/)[0];
      sgMail
        .send({
          to: user.email,
          from: process.env.SENDGRID_FROM_EMAIL,
          subject: `Welcome to Nikofy.ng, ${first}!`,
          text: `Hi ${first}, welcome to Nikofy.ng (@${user.username}). Next steps: set your 4-digit transaction passcode, enable Google Authenticator 2FA, and complete KYC to unlock higher limits. Need help? Email support@nikofy.ng.`,
          html: `<div style="font-family:Arial,sans-serif;max-width:520px"><h2 style="color:#064E3B">Welcome to Nikofy.ng, ${first}!</h2><p>Your account <strong>@${user.username}</strong> is ready. Fast, secure and smart: gaming top-ups, data and bills, crypto, gift cards and free P2P transfers in one place.</p><p><strong>Get started:</strong></p><ol><li>Set your 4-digit transaction passcode</li><li>Enable Google Authenticator 2FA</li><li>Complete KYC to unlock higher limits</li></ol><p>Need help? Email <a href="mailto:support@nikofy.ng">support@nikofy.ng</a>.</p></div>`,
        })
        .catch((e) => console.error('Welcome email error:', e));
    }

    const token = jwt.sign(
      { userId: user.id, tv: nextTv },
      JWT_SECRET,
      { expiresIn: '7d' }
    );
    return res.json({
      ok: true,
      token,
      user: {
        id: user.id,
        email: user.email,
        phone: user.phone,
        username: user.username,
        kycTier: kycState.kycTier,
        kycStatus: user.kyc_status,
        accountStatus: kycState.accountStatus,
        totpEnabled: Boolean(user.totp_enabled),
      },
      wallets,
      notification,
    });
  } catch (err) {
    await client.query('ROLLBACK');
    console.error('OTP verify error:', err);
    return res.status(500).json({ ok: false, error: `OTP verification failed: ${err.message}` });
  } finally {
    client.release();
  }
}

async function handleLoginInitiate(req, res) {
  const identifier = String(req.body?.identifier || req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  if (!identifier || !password) {
    return res.status(400).json({ ok: false, error: 'Enter your email and password.' });
  }
  const fail = () =>
    res.status(401).json({ ok: false, error: 'Incorrect email or password. Forgot your password? Tap "Forgot password?" to reset it.' });

  try {
    const { rows } = await pool.query(
      `SELECT id, email, password_hash, failed_logins, locked_until
       FROM users WHERE LOWER(email) = $1 OR phone = $1 LIMIT 1`,
      [identifier]
    );
    if (!rows.length) return fail();
    const u = rows[0];

    if (u.locked_until && new Date(u.locked_until) > new Date()) {
      return res.status(429).json({ ok: false, error: 'Too many wrong attempts. Try again in 15 minutes, or reset your password.' });
    }

    const ok = await bcrypt.compare(password, u.password_hash || '');
    if (!ok) {
      const n = Number(u.failed_logins || 0) + 1;
      await pool.query(`UPDATE users SET failed_logins = $1, locked_until = $2 WHERE id = $3`, [
        n >= 5 ? 0 : n,
        n >= 5 ? new Date(Date.now() + 15 * 60 * 1000) : null,
        u.id,
      ]);
      return fail();
    }

    await pool.query(`UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1`, [u.id]);
    req.pwVerified = true;
    req.body = { ...req.body, email: u.email, purpose: 'LOGIN' };
    const origJson = res.json.bind(res);
    res.json = (b) => origJson({ ...b, email: u.email });
    return handleSendOtp(req, res);
  } catch (err) {
    console.error('/api/auth/login/initiate error:', err);
    return res.status(500).json({ ok: false, error: 'Could not sign you in right now. Please try again.' });
  }
}

app.post('/api/auth/register', handleRegister);
app.post('/api/auth/register/initiate', authLimiter, handleSendOtp);
app.post('/api/auth/register/verify-otp', authLimiter, handleVerifyOtp);
app.post('/api/auth/login', authLimiter, loginConnectionGuard, handleLogin);
app.post('/api/auth/login/initiate', authLimiter, loginConnectionGuard, handleLoginInitiate);
app.post('/api/auth/login/verify-otp', authLimiter, handleVerifyOtp);
app.post('/api/auth/otp/send', authLimiter, handleSendOtp);
app.post('/api/auth/otp/verify', authLimiter, handleVerifyOtp);

app.post('/api/auth/logout', authRequired, async (req, res) => {
  try {
    await pool.query(
      `UPDATE users SET token_version = COALESCE(token_version, 0) + 1, last_active_at = NULL WHERE id = $1`,
      [req.userId]
    );
    return res.json({ ok: true, message: 'Signed out successfully.' });
  } catch (err) {
    console.error('/api/auth/logout error:', err);
    return res.status(500).json({ ok: false, error: 'Could not sign out right now.' });
  }
});

app.post('/api/auth/password/forgot', authLimiter, async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  if (!email || !email.includes('@')) {
    return res.status(400).json({ ok: false, error: 'Enter a valid email address.' });
  }
  const generic = { ok: true, message: 'If an account exists for that email, a 6-digit code has been sent.' };
  try {
    const { rows } = await pool.query(`SELECT id, full_name, username FROM users WHERE LOWER(email) = $1 LIMIT 1`, [email]);
    if (!rows.length) return res.json(generic);

    const { rows: recent } = await pool.query(
      `SELECT COUNT(*)::int AS n FROM email_otps
       WHERE email = $1 AND purpose = 'PWRESET' AND created_at > NOW() - INTERVAL '1 hour'`,
      [email]
    );
    if (recent[0].n >= 3) return res.json(generic);

    const code = String(crypto.randomInt(100000, 1000000));
    const codeHash = hashOtpCode(code);
    await pool.query(`UPDATE email_otps SET used = TRUE WHERE email = $1 AND purpose = 'PWRESET' AND used = FALSE`, [email]);
    await pool.query(
      `INSERT INTO email_otps (email, purpose, code, code_hash, expires_at) VALUES ($1, 'PWRESET', 'HASHED', $2, $3)`,
      [email, codeHash, new Date(Date.now() + 10 * 60 * 1000)]
    );

    if (process.env.SENDGRID_API_KEY && process.env.SENDGRID_FROM_EMAIL) {
      const first = String(rows[0].full_name || rows[0].username || 'there').split(/\s+/)[0];
      sgMail
        .send({
          to: email,
          from: process.env.SENDGRID_FROM_EMAIL,
          subject: `Your Nikofy.ng password reset code: ${code}`,
          text: `Hi ${first}, your Nikofy.ng password reset code is ${code}. It expires in 10 minutes. If you did not ask for this, ignore this email and your password will stay the same.`,
          html: `<div style="font-family:Arial,sans-serif;max-width:480px"><h2 style="color:#064E3B">Reset your password</h2><p>Hi ${first}, use this code to reset your Nikofy.ng password:</p><p style="font-size:30px;font-weight:800;letter-spacing:8px">${code}</p><p>It expires in 10 minutes. If you did not ask for this, ignore this email and your password will stay the same.</p></div>`,
        })
        .catch((e) => console.error('Password reset email error:', e));
    }
    return res.json(generic);
  } catch (err) {
    console.error('/api/auth/password/forgot error:', err);
    return res.status(500).json({ ok: false, error: 'Could not process your request. Please try again.' });
  }
});

app.post('/api/auth/password/reset', authLimiter, async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const code = String(req.body?.code || '').trim();
  const newPassword = String(req.body?.newPassword || '');
  if (!email || !/^[0-9]{6}$/.test(code)) {
    return res.status(400).json({ ok: false, error: 'Enter your email and the 6-digit code.' });
  }
  if (newPassword.length < 6) {
    return res.status(400).json({ ok: false, error: 'New password must be at least 6 characters.' });
  }

  const expectedHash = hashOtpCode(code);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      `SELECT id, code, code_hash, attempts FROM email_otps
       WHERE email = $1 AND purpose = 'PWRESET' AND used = FALSE AND expires_at > NOW()
       ORDER BY id DESC LIMIT 1 FOR UPDATE`,
      [email]
    );
    if (!rows.length) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: 'Invalid or expired code. Please request a new one.' });
    }
    const otp = rows[0];
    if (otp.attempts >= 5) {
      await client.query(`UPDATE email_otps SET used = TRUE WHERE id = $1`, [otp.id]);
      await client.query('COMMIT');
      return res.status(429).json({ ok: false, error: 'Too many incorrect attempts. Please request a new code.' });
    }
    const validOtp = otp.code_hash
      ? safeEqualPasscode(otp.code_hash, expectedHash)
      : safeEqualPasscode(otp.code, code);
    if (!validOtp) {
      await client.query(`UPDATE email_otps SET attempts = attempts + 1 WHERE id = $1`, [otp.id]);
      await client.query('COMMIT');
      return res.status(400).json({ ok: false, error: 'Incorrect code. Please check and try again.' });
    }

    const hash = await bcrypt.hash(newPassword, 10);
    const upd = await client.query(
      `UPDATE users SET password_hash = $1, token_version = COALESCE(token_version, 0) + 1 WHERE LOWER(email) = $2 RETURNING id`,
      [hash, email]
    );
    await client.query(`UPDATE email_otps SET used = TRUE WHERE email = $1 AND purpose = 'PWRESET'`, [email]);
    if (upd.rows.length) {
      await createNotification(client, {
        userId: upd.rows[0].id,
        category: 'SECURITY',
        title: 'Password Changed',
        message: `Your Nikofy.ng password was changed on ${formatActionTime()}. If this was not you, email support@nikofy.ng immediately.`,
      });
    }
    await client.query('COMMIT');

    if (process.env.SENDGRID_API_KEY && process.env.SENDGRID_FROM_EMAIL) {
      sgMail
        .send({
          to: email,
          from: process.env.SENDGRID_FROM_EMAIL,
          subject: 'Your Nikofy.ng password was changed',
          text: 'Your Nikofy.ng password was just changed. If this was not you, email support@nikofy.ng immediately.',
        })
        .catch((e) => console.error('Password changed email error:', e));
    }
    return res.json({ ok: true, message: 'Password updated. You can now sign in.' });
  } catch (err) {
    await client.query('ROLLBACK');
    console.error('/api/auth/password/reset error:', err);
    return res.status(500).json({ ok: false, error: 'Could not change the password. Please try again.' });
  } finally {
    client.release();
  }
});

// ============================================================================
// PASSCODE, SENSITIVE ACCOUNT UPDATES & 2FA (TOTP)
// ============================================================================
async function handlePasscodeUpdate(req, res) {
  const passcode = String(req.body?.passcode || req.body?.pin || '').trim();
  const finalTotp = req.body?.totpCode || req.body?.code || req.body?.totp || '';
  if (!/^[0-9]{4}$/.test(passcode)) {
    return res.status(400).json({ ok: false, error: 'Passcode must be 4 digits.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const totpCheck = await verifyTotpRequirement(client, req.userId, finalTotp, {
      requireEvenIfDisabled: true,
    });
    if (!totpCheck.ok) {
      await client.query('ROLLBACK');
      return res.status(401).json(totpCheck);
    }

    const hash = await bcrypt.hash(passcode, 10);
    await client.query(
      `UPDATE users SET passcode_hash = $1, pin_hash = $1 WHERE id = $2`,
      [hash, req.userId]
    );
    await client.query('COMMIT');
    return res.json({ ok: true, message: '4-digit transaction passcode updated.' });
  } catch (err) {
    await client.query('ROLLBACK');
    return res.status(500).json({ ok: false, error: 'Could not save passcode.' });
  } finally {
    client.release();
  }
}

app.post(['/api/security/passcode/set', '/api/security/passcode/change', '/api/security/pin/change'], authRequired, handlePasscodeUpdate);

app.post('/api/security/passcode/verify', authRequired, async (req, res) => {
  const passcode = String(req.body?.passcode || req.body?.pin || '').trim();
  const client = await pool.connect();
  try {
    const valid = await verifyPasscodeIfProvided(client, req.userId, passcode, true);
    if (!valid) return res.status(400).json({ ok: false, error: 'Incorrect 4-digit passcode.' });
    return res.json({ ok: true });
  } finally {
    client.release();
  }
});

app.post('/api/security/password/change', authRequired, async (req, res) => {
  const currentPassword = String(req.body?.currentPassword || '');
  const newPassword = String(req.body?.newPassword || req.body?.password || '');
  const finalTotp = req.body?.totpCode || req.body?.code || req.body?.totp || '';

  if (newPassword.length < 6) {
    return res.status(400).json({ ok: false, error: 'New password must be at least 6 characters.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const totpCheck = await verifyTotpRequirement(client, req.userId, finalTotp, {
      requireEvenIfDisabled: true,
    });
    if (!totpCheck.ok) {
      await client.query('ROLLBACK');
      return res.status(401).json(totpCheck);
    }

    const { rows } = await client.query(`SELECT password_hash FROM users WHERE id = $1`, [req.userId]);
    if (!rows.length) {
      await client.query('ROLLBACK');
      return res.status(404).json({ ok: false, error: 'User not found.' });
    }
    if (rows[0].password_hash && currentPassword) {
      const match = await bcrypt.compare(currentPassword, rows[0].password_hash);
      if (!match) {
        await client.query('ROLLBACK');
        return res.status(400).json({ ok: false, error: 'Current password is incorrect.' });
      }
    }

    const newHash = await bcrypt.hash(newPassword, 10);
    await client.query(
      `UPDATE users SET password_hash = $1, token_version = COALESCE(token_version, 0) + 1 WHERE id = $2`,
      [newHash, req.userId]
    );
    await client.query('COMMIT');
    return res.json({ ok: true, message: 'Login password updated. Please sign in again.' });
  } catch (err) {
    await client.query('ROLLBACK');
    return res.status(500).json({ ok: false, error: 'Could not update password.' });
  } finally {
    client.release();
  }
});

app.post('/api/security/email/change', authRequired, async (req, res) => {
  const newEmail = String(req.body?.newEmail || req.body?.email || '').trim().toLowerCase();
  const finalTotp = req.body?.totpCode || req.body?.code || req.body?.totp || '';

  if (!newEmail || !newEmail.includes('@')) {
    return res.status(400).json({ ok: false, error: 'Valid new email address is required.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const totpCheck = await verifyTotpRequirement(client, req.userId, finalTotp, {
      requireEvenIfDisabled: true,
    });
    if (!totpCheck.ok) {
      await client.query('ROLLBACK');
      return res.status(401).json(totpCheck);
    }

    const taken = await client.query(
      `SELECT id FROM users WHERE LOWER(email) = $1 AND id <> $2`,
      [newEmail, req.userId]
    );
    if (taken.rows.length) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: 'Email address is already in use.' });
    }

    await client.query(`UPDATE users SET email = $1 WHERE id = $2`, [newEmail, req.userId]);
    await client.query('COMMIT');
    return res.json({ ok: true, email: newEmail, message: 'Email address updated.' });
  } catch (err) {
    await client.query('ROLLBACK');
    return res.status(500).json({ ok: false, error: 'Could not update email address.' });
  } finally {
    client.release();
  }
});

app.post('/api/security/phone/change', authRequired, async (req, res) => {
  const newPhone = String(req.body?.newPhone || req.body?.phone || '').trim();
  const finalTotp = req.body?.totpCode || req.body?.code || req.body?.totp || '';

  if (!newPhone || newPhone.length < 7) {
    return res.status(400).json({ ok: false, error: 'Valid phone number is required.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const totpCheck = await verifyTotpRequirement(client, req.userId, finalTotp, {
      requireEvenIfDisabled: true,
    });
    if (!totpCheck.ok) {
      await client.query('ROLLBACK');
      return res.status(401).json(totpCheck);
    }

    await client.query(`UPDATE users SET phone = $1 WHERE id = $2`, [newPhone, req.userId]);
    await client.query('COMMIT');
    return res.json({ ok: true, phone: newPhone, message: 'Phone number updated.' });
  } catch (err) {
    await client.query('ROLLBACK');
    return res.status(500).json({ ok: false, error: 'Could not update phone number.' });
  } finally {
    client.release();
  }
});

app.post(['/api/2fa/totp/setup', '/api/security/totp/setup'], authRequired, async (req, res) => {
  try {
    const { rows } = await pool.query(`SELECT email, totp_secret FROM users WHERE id = $1`, [req.userId]);
    if (!rows.length) return res.status(404).json({ ok: false, error: 'User not found.' });

    const secret = rows[0].totp_secret || generateBase32Secret(20);
    await pool.query(`UPDATE users SET totp_secret = $1 WHERE id = $2`, [secret, req.userId]);

    const label = encodeURIComponent(`Nikofy.ng:${rows[0].email}`);
    const otpauthUrl = `otpauth://totp/${label}?secret=${secret}&issuer=Nikofy.ng&algorithm=SHA1&digits=6&period=30`;

    return res.json({ ok: true, manualKey: secret, secret, otpauthUrl });
  } catch (err) {
    return res.status(500).json({ ok: false, error: 'Could not generate TOTP secret.' });
  }
});

app.post(['/api/2fa/totp/verify', '/api/security/totp/verify'], authRequired, async (req, res) => {
  const code = String(req.body?.code || req.body?.token || '').trim();
  const enable = req.body?.enable === undefined ? true : Boolean(req.body?.enable);
  try {
    const { rows } = await pool.query(`SELECT totp_secret FROM users WHERE id = $1`, [req.userId]);
    let secret = rows[0]?.totp_secret;
    if (!secret && req.body?.secret) {
      secret = String(req.body.secret).trim();
      await pool.query(`UPDATE users SET totp_secret = $1 WHERE id = $2`, [secret, req.userId]);
    }
    if (!verifyTotpToken(secret, code, 1)) {
      return res.status(400).json({ ok: false, error: 'Invalid 6-digit Google Authenticator code.' });
    }
    await pool.query(`UPDATE users SET totp_enabled = $1 WHERE id = $2`, [enable, req.userId]);
    return res.json({ ok: true, totpEnabled: enable });
  } catch (err) {
    return res.status(500).json({ ok: false, error: '2FA verification error.' });
  }
});

// ============================================================================
// KYC VERIFICATION
// ============================================================================
app.post('/api/kyc/verify', authRequired, async (req, res) => {
  const requestedTier = String(req.body?.tier || 'TIER_1').toUpperCase();
  const idNumber = String(req.body?.idNumber || '').trim();
  const dateOfBirth = String(req.body?.dateOfBirth || '').trim();
  const selfieImage = req.body?.selfieImage || null;

  if (!['TIER_1', 'TIER_2'].includes(requestedTier)) {
    return res.status(400).json({ ok: false, error: 'Invalid KYC tier.' });
  }
  if (!/^[0-9]{11}$/.test(idNumber)) {
    return res.status(400).json({ ok: false, error: 'Enter a valid 11-digit BVN or NIN.' });
  }
  if (requestedTier === 'TIER_2' && !selfieImage) {
    return res.status(400).json({ ok: false, error: 'Selfie photo is required for Tier 2 (NIN) verification.' });
  }
  const selfieErr = validateImagePayload(selfieImage, 'Selfie photo');
  if (selfieErr) {
    return res.status(400).json({ ok: false, error: selfieErr });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(`SELECT kyc_tier FROM users WHERE id = $1 FOR UPDATE`, [req.userId]);
    if (!rows.length) {
      await client.query('ROLLBACK');
      return res.status(404).json({ ok: false, error: 'User not found.' });
    }

    const existingTier = rows[0].kyc_tier;
    const finalTier = existingTier === 'TIER_2' && requestedTier === 'TIER_1' ? 'TIER_2' : requestedTier;

    await client.query(
      `UPDATE users
       SET kyc_tier = $1,
           kyc_status = 'Verified',
           kyc_id_number = $2,
           account_status = 'ACTIVE',
           date_of_birth = COALESCE(NULLIF($3, ''), date_of_birth)
       WHERE id = $4`,
      [finalTier, idNumber, dateOfBirth, req.userId]
    );

    const kycState = await applyAutoFreezeRules(client, req.userId);
    await client.query('COMMIT');
    return res.json({
      ok: true,
      kycTier: kycState.kycTier,
      kycStatus: 'Verified',
      accountStatus: kycState.accountStatus,
    });
  } catch (err) {
    await client.query('ROLLBACK');
    return res.status(500).json({ ok: false, error: `KYC verification failed: ${err.message}` });
  } finally {
    client.release();
  }
});

// ============================================================================
// CRYPTO TRADE, PAYSTACK DEPOSIT, P2P, BANK WITHDRAWAL & EXTERNAL CRYPTO
// ============================================================================
async function handleTradeExecute(req, res) {
  const side = String(req.body?.side || '').toUpperCase();
  const asset = String(req.body?.asset || '').toUpperCase();
  const assetCfg = getAssetConfig(asset);
  const rateNgn = Number(req.body?.rateNgn || 0);
  if (!['BUY', 'SELL'].includes(side) || !assetCfg || !assetCfg.enabledTrade || !Number.isFinite(rateNgn) || !(rateNgn > 0)) {
    return res.status(400).json({ ok: false, error: 'Invalid trade parameters or unsupported asset.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await ensureDefaultWallets(client, req.userId);
    await lockWalletsDeterministic(client, [
      { userId: req.userId, asset: 'NGN' },
      { userId: req.userId, asset },
    ]);

    const { rows: uRows } = await client.query(
      `SELECT account_status FROM users WHERE id = $1 FOR UPDATE`,
      [req.userId]
    );
    if (uRows[0]?.account_status === 'FROZEN') {
      await client.query('ROLLBACK');
      return res.status(403).json({ ok: false, error: 'Account is frozen. Upgrade to Tier 2 (NIN) to trade.' });
    }

    const scale = assetCfg.scale;
    const decimals = assetCfg.decimals;
    const ref = makeRef('TRD');

    if (side === 'BUY') {
      const ngnAmount = Number(req.body?.ngnAmount);
      const ngnMinor = toSafeMinor(ngnAmount, 100);
      if (!Number.isFinite(ngnAmount) || ngnAmount <= 0 || !ngnMinor) {
        await client.query('ROLLBACK');
        return res.status(400).json({ ok: false, error: 'Invalid NGN amount.' });
      }

      const debit = await setWalletBalanceMinor(client, req.userId, 'NGN', -ngnMinor);
      if (debit.rowCount === 0) {
        await client.query('ROLLBACK');
        return res.status(400).json({ ok: false, error: 'Insufficient NGN balance.' });
      }

      const cryptoCredited = Number(((ngnAmount * 0.995) / rateNgn).toFixed(decimals));
      const cryptoMinor = toSafeMinor(cryptoCredited, scale);
      if (!cryptoMinor) {
        await client.query('ROLLBACK');
        return res.status(400).json({ ok: false, error: 'Calculated crypto amount too small.' });
      }

      const credit = await setWalletBalanceMinor(client, req.userId, asset, cryptoMinor);
      if (credit.rowCount === 0) {
        await client.query('ROLLBACK');
        return res.status(400).json({ ok: false, error: `Could not credit ${asset} wallet.` });
      }

      await client.query(
        `INSERT INTO ledger_entries (user_id, reference, entry_type, title, subtitle, amount_text, numeric_ngn, meta_json)
         VALUES ($1, $2, 'BUY_CRYPTO', $3, $4, $5, $6, $7)`,
        [
          req.userId,
          ref,
          `Bought ${cryptoCredited.toFixed(decimals)} ${asset}`,
          `Paid ${formatNgn(ngnAmount)}`,
          `+${cryptoCredited.toFixed(decimals)} ${asset}`,
          -ngnAmount,
          JSON.stringify({ side, asset, ngnAmount, cryptoCredited, rateNgn }),
        ]
      );

      await applyAutoFreezeRules(client, req.userId);
      const wallets = await getUserWallets(client, req.userId);
      await client.query('COMMIT');
      return res.json({ ok: true, reference: ref, cryptoCredited, wallets });
    } else {
      const cryptoAmount = Number(req.body?.cryptoAmount);
      const cryptoMinor = toSafeMinor(cryptoAmount, scale);
      if (!Number.isFinite(cryptoAmount) || cryptoAmount <= 0 || !cryptoMinor) {
        await client.query('ROLLBACK');
        return res.status(400).json({ ok: false, error: 'Invalid crypto amount.' });
      }

      const debit = await setWalletBalanceMinor(client, req.userId, asset, -cryptoMinor);
      if (debit.rowCount === 0) {
        await client.query('ROLLBACK');
        return res.status(400).json({ ok: false, error: `Insufficient ${asset} balance.` });
      }

      const ngnCredited = Number((cryptoAmount * rateNgn * 0.995).toFixed(2));
      const ngnMinor = toSafeMinor(ngnCredited, 100);
      if (!ngnMinor) {
        await client.query('ROLLBACK');
        return res.status(400).json({ ok: false, error: 'Calculated NGN payout too small.' });
      }

      const credit = await setWalletBalanceMinor(client, req.userId, 'NGN', ngnMinor);
      if (credit.rowCount === 0) {
        await client.query('ROLLBACK');
        return res.status(400).json({ ok: false, error: 'Could not credit NGN wallet.' });
      }

      await client.query(
        `INSERT INTO ledger_entries (user_id, reference, entry_type, title, subtitle, amount_text, numeric_ngn, meta_json)
         VALUES ($1, $2, 'SELL_CRYPTO', $3, $4, $5, $6, $7)`,
        [
          req.userId,
          ref,
          `Sold ${cryptoAmount} ${asset}`,
          `Credited ${formatNgn(ngnCredited)}`,
          `+${formatNgn(ngnCredited)}`,
          ngnCredited,
          JSON.stringify({ side, asset, cryptoAmount, ngnCredited, rateNgn }),
        ]
      );

      await applyAutoFreezeRules(client, req.userId);
      const wallets = await getUserWallets(client, req.userId);
      await client.query('COMMIT');
      return res.json({ ok: true, reference: ref, ngnCredited, wallets });
    }
  } catch (err) {
    await client.query('ROLLBACK');
    return res.status(500).json({ ok: false, error: `Trade execution failed: ${err.message}` });
  } finally {
    client.release();
  }
}

app.post('/api/trade/execute', authRequired, moneyLimiter, handleTradeExecute);
app.post('/api/trade/crypto', authRequired, moneyLimiter, handleTradeExecute);

// Paystack server-side verification parked as the final step after test mode.
app.post(['/api/deposits/ngn/paystack/verify', '/api/ngn/deposit/verify'], authRequired, async (req, res) => {
  const reference = String(req.body?.reference || '').trim();
  const amountNgn = Number(req.body?.amountNgn || 0);
  if (!reference) {
    return res.status(400).json({ ok: false, error: 'Payment reference is required.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await ensureDefaultWallets(client, req.userId);
    await lockWalletsDeterministic(client, [{ userId: req.userId, asset: 'NGN' }]);

    const existing = await client.query(`SELECT id FROM ledger_entries WHERE reference = $1`, [reference]);
    if (existing.rows.length) {
      const wallets = await getUserWallets(client, req.userId);
      await client.query('COMMIT');
      return res.json({ ok: true, reference, creditedNgn: amountNgn, wallets, message: 'Deposit already recorded.' });
    }

    const creditNgn = amountNgn > 0 ? amountNgn : 0;
    const creditMinor = toSafeMinor(creditNgn, 100);
    let notification = null;

    if (creditMinor) {
      const completedAt = new Date();
      const credit = await setWalletBalanceMinor(client, req.userId, 'NGN', creditMinor);
      if (credit.rowCount === 0) {
        await client.query('ROLLBACK');
        return res.status(400).json({ ok: false, error: 'Could not credit NGN wallet.' });
      }
      await client.query(
        `INSERT INTO ledger_entries (user_id, reference, entry_type, title, subtitle, amount_text, numeric_ngn, created_at)
         VALUES ($1, $2, 'NGN_DEPOSIT', 'NGN Wallet Deposit (Paystack)', $3, $4, $5, $6)`,
        [req.userId, reference, `Ref ${reference}`, `+${formatNgn(creditNgn)}`, creditNgn, completedAt]
      );

      notification = await createNotification(client, {
        userId: req.userId,
        category: 'DEPOSIT',
        title: 'NGN Deposit Successful',
        message: `${formatNgn(creditNgn)} was credited to your NGN wallet on ${formatActionTime(completedAt)} (Ref: ${reference}).`,
        reference,
        meta: {
          amountNgn: creditNgn,
          asset: 'NGN',
          provider: 'PAYSTACK',
          completedAt: completedAt.toISOString(),
        },
        occurredAt: completedAt,
      });
    }

    await applyAutoFreezeRules(client, req.userId);
    const wallets = await getUserWallets(client, req.userId);
    await client.query('COMMIT');
    return res.json({ ok: true, reference, creditedNgn: creditNgn, wallets, notification });
  } catch (err) {
    await client.query('ROLLBACK');
    return res.status(500).json({ ok: false, error: `Deposit verification error: ${err.message}` });
  } finally {
    client.release();
  }
});

app.get('/api/p2p/lookup', authRequired, async (req, res) => {
  const q = String(req.query?.username || req.query?.recipient || req.query?.q || '')
    .trim()
    .replace(/^@+/, '')
    .toLowerCase();
  if (!q) {
    return res.status(400).json({ ok: false, error: 'Enter a @username or email to search.' });
  }

  try {
    const { rows } = await pool.query(
      `SELECT id, username, email FROM users
       WHERE LOWER(username) = $1 OR LOWER(email) = $1
       LIMIT 1`,
      [q]
    );
    if (!rows.length) {
      return res.status(404).json({ ok: false, error: `No Nikofy.ng account found for @${q}.` });
    }
    const formatted = {
      ...rows[0],
      username: rows[0].username.startsWith('@') ? rows[0].username : `@${rows[0].username}`,
    };
    return res.json({ ok: true, recipient: formatted, user: formatted, found: true });
  } catch (err) {
    return res.status(500).json({ ok: false, error: `Lookup failed: ${err.message}` });
  }
});

async function handleP2pTransfer(req, res) {
  const recipientQuery = String(req.body?.recipientUsername || req.body?.recipient || req.body?.username || '')
    .trim()
    .replace(/^@+/, '')
    .toLowerCase();
  const asset = String(req.body?.currency || req.body?.asset || 'NGN').trim().toUpperCase();
  const amount = Number(req.body?.amount);
  const passcode = req.body?.passcode;

  if (!recipientQuery || !Number.isFinite(amount) || !(amount > 0)) {
    return res.status(400).json({ ok: false, error: 'Recipient and positive amount required.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const pinOk = await verifyPasscodeIfProvided(client, req.userId, passcode);
    if (!pinOk) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: 'Invalid 4-digit passcode.' });
    }

    const { rows: senderRows } = await client.query(
      `SELECT id, username, email, account_status FROM users WHERE id = $1 FOR UPDATE`,
      [req.userId]
    );
    const sender = senderRows[0];
    if (!sender) {
      await client.query('ROLLBACK');
      return res.status(404).json({ ok: false, error: 'Sender account not found.' });
    }
    if (String(sender.account_status || '').toUpperCase() !== 'ACTIVE') {
      await client.query('ROLLBACK');
      return res.status(403).json({ ok: false, error: 'Your account is not active for P2P transfers.' });
    }

    const { rows: recRows } = await client.query(
      `SELECT id, username, email, account_status FROM users
       WHERE LOWER(username) = $1 OR LOWER(email) = $1
       LIMIT 1
       FOR UPDATE`,
      [recipientQuery]
    );
    if (!recRows.length) {
      await client.query('ROLLBACK');
      return res.status(404).json({
        ok: false,
        error: `No Nikofy.ng account found for @${recipientQuery}. Ask them to sign in once so their handle is active.`,
      });
    }
    const recipient = recRows[0];
    if (recipient.id === req.userId) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: 'Cannot send P2P transfer to yourself.' });
    }

    await ensureDefaultWallets(client, req.userId);
    await ensureDefaultWallets(client, recipient.id);
    await lockWalletsDeterministic(client, [
      { userId: req.userId, asset },
      { userId: recipient.id, asset },
    ]);

    const scale = getAssetScale(asset);
    const minor = toSafeMinor(amount, scale);
    if (!minor) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: 'Transfer amount too small or invalid.' });
    }

    const debit = await setWalletBalanceMinor(client, req.userId, asset, -minor);
    if (debit.rowCount === 0) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: `Insufficient ${asset} balance.` });
    }

    const credit = await setWalletBalanceMinor(client, recipient.id, asset, minor);
    if (credit.rowCount === 0) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: `Could not credit recipient ${asset} wallet.` });
    }

    const completedAt = new Date();
    const formattedTime = formatActionTime(completedAt);
    const outRef = makeRef('P2POUT');
    const inRef = makeRef('P2PIN');
    const amtLabel = asset === 'NGN' ? formatNgn(amount) : `${amount} ${asset}`;
    const ngnImpact = asset === 'NGN' ? Number(amount.toFixed(2)) : 0;
    const senderHandle = sender.username || `user #${req.userId}`;

    await client.query(
      `INSERT INTO ledger_entries (user_id, reference, entry_type, title, subtitle, amount_text, numeric_ngn, created_at)
       VALUES ($1, $2, 'P2P_SEND', $3, $4, $5, $6, $7)`,
      [
        req.userId,
        outRef,
        `P2P Sent to @${recipient.username}`,
        recipient.email,
        `-${amtLabel}`,
        -ngnImpact,
        completedAt,
      ]
    );
    await client.query(
      `INSERT INTO ledger_entries (user_id, reference, entry_type, title, subtitle, amount_text, numeric_ngn, created_at)
       VALUES ($1, $2, 'P2P_RECEIVE', 'P2P Received', $3, $4, $5, $6)`,
      [
        recipient.id,
        inRef,
        `From @${senderHandle}`,
        `+${amtLabel}`,
        ngnImpact,
        completedAt,
      ]
    );

    const notification = await createNotification(client, {
      userId: req.userId,
      category: 'TRANSFER',
      title: 'P2P Transfer Sent',
      message: `You sent ${amtLabel} to @${recipient.username} on ${formattedTime} (Ref: ${outRef}).`,
      reference: outRef,
      meta: {
        direction: 'OUT',
        asset,
        amount,
        recipientId: recipient.id,
        recipientUsername: recipient.username,
        completedAt: completedAt.toISOString(),
      },
      occurredAt: completedAt,
    });

    await createNotification(client, {
      userId: recipient.id,
      category: 'TRANSFER',
      title: 'P2P Transfer Received',
      message: `You received ${amtLabel} from @${senderHandle} on ${formattedTime} (Ref: ${inRef}).`,
      reference: inRef,
      meta: {
        direction: 'IN',
        asset,
        amount,
        senderId: req.userId,
        senderUsername: sender.username || null,
        completedAt: completedAt.toISOString(),
      },
      occurredAt: completedAt,
    });

    await applyAutoFreezeRules(client, recipient.id);
    const wallets = await getUserWallets(client, req.userId);
    await client.query('COMMIT');
    return res.json({ ok: true, reference: outRef, recipient: recipient.username, wallets, notification });
  } catch (err) {
    await client.query('ROLLBACK');
    console.error('P2P transfer error:', err);
    return res.status(500).json({ ok: false, error: `P2P transfer failed: ${err.message}` });
  } finally {
    client.release();
  }
}

app.post('/api/p2p/transfer', authRequired, moneyLimiter, handleP2pTransfer);
app.post('/api/p2p/send', authRequired, moneyLimiter, handleP2pTransfer);

app.get('/api/bank/resolve', authRequired, async (req, res) => {
  const accountNumber = String(req.query?.account_number || '').replace(/\D/g, '').slice(0, 10);
  const bankCode = String(req.query?.bank_code || '').trim();
  if (!/^[0-9]{10}$/.test(accountNumber) || !bankCode) {
    return res.status(400).json({ ok: false, error: '10-digit account_number and bank_code required.' });
  }

  if (process.env.PAYSTACK_SECRET_KEY) {
    try {
      const resp = await fetch(
        `https://api.paystack.co/bank/resolve?account_number=${accountNumber}&bank_code=${encodeURIComponent(bankCode)}`,
        { headers: { Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}` } }
      );
      const data = await resp.json().catch(() => ({}));
      if (resp.ok && data.status && data.data?.account_name) {
        return res.json({
          ok: true,
          accountName: data.data.account_name,
          accountNumber,
          bankCode,
        });
      }
      return res.status(400).json({ ok: false, error: data.message || 'Could not resolve bank account.' });
    } catch (err) {
      return res.status(502).json({ ok: false, error: 'Bank resolution service unavailable.' });
    }
  }

  return res.json({
    ok: true,
    sandbox: true,
    accountName: `NIKOFY VERIFIED USER (${accountNumber.slice(-4)})`,
    accountNumber,
    bankCode,
  });
});

async function handleNgnWithdrawal(req, res) {
  const {
    bankCode,
    bankName,
    accountNumber,
    accountName,
    amountNgn,
    amountKobo,
    passcode,
    totpCode,
    code,
    totp,
  } = req.body || {};
  const finalTotp = totpCode || code || totp || '';
  const amtMinor = amountKobo !== undefined ? Number(amountKobo) : Math.round(Number(amountNgn || 0) * 100);
  const feeMinor = 3000; // fixed ₦30
  const totalMinor = amtMinor + feeMinor;

  if (
    !/^[0-9]{10}$/.test(String(accountNumber || '')) ||
    !Number.isSafeInteger(amtMinor) ||
    !(amtMinor >= 100000) ||
    !Number.isSafeInteger(totalMinor) ||
    !(totalMinor > 0)
  ) {
    return res.status(400).json({ ok: false, error: 'Valid 10-digit account number and minimum ₦1,000 required.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const pinOk = await verifyPasscodeIfProvided(client, req.userId, passcode);
    if (!pinOk) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: 'Invalid 4-digit passcode.' });
    }

    const kycCheck = await requireKycTier2(client, req.userId);
    if (!kycCheck.ok) {
      await client.query('ROLLBACK');
      return res.status(403).json(kycCheck);
    }

    const totpCheck = await verifyTotpRequirement(client, req.userId, finalTotp, {
      requireEvenIfDisabled: true,
    });
    if (!totpCheck.ok) {
      await client.query('ROLLBACK');
      return res.status(401).json(totpCheck);
    }

    await ensureDefaultWallets(client, req.userId);
    await lockWalletsDeterministic(client, [{ userId: req.userId, asset: 'NGN' }]);

    const debit = await setWalletBalanceMinor(client, req.userId, 'NGN', -totalMinor);
    if (debit.rowCount === 0) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: 'Insufficient NGN balance.' });
    }

    const completedAt = new Date();
    const ref = makeRef('WDR');
    const totalNgn = totalMinor / 100;
    const destLabel = `${accountName || accountNumber} (${bankName || bankCode || 'Bank'})`;

    await client.query(
      `INSERT INTO ledger_entries (user_id, reference, entry_type, title, subtitle, amount_text, numeric_ngn, created_at)
       VALUES ($1, $2, 'NGN_WITHDRAW', $3, $4, $5, $6, $7)`,
      [
        req.userId,
        ref,
        `Bank Transfer to ${accountName || accountNumber}`,
        `${bankName || bankCode} • ${accountNumber}`,
        `-${formatNgn(totalNgn)}`,
        -totalNgn,
        completedAt,
      ]
    );

    const notification = await createNotification(client, {
      userId: req.userId,
      category: 'WITHDRAWAL',
      title: 'NGN Withdrawal Successful',
      message: `${formatNgn(totalNgn)} withdrawn to ${destLabel} • ${accountNumber} on ${formatActionTime(completedAt)} (Ref: ${ref}).`,
      reference: ref,
      meta: {
        channel: 'BANK',
        bankCode,
        bankName,
        accountNumber,
        accountName,
        totalNgn,
        completedAt: completedAt.toISOString(),
      },
      occurredAt: completedAt,
    });

    const wallets = await getUserWallets(client, req.userId);
    await client.query('COMMIT');
    return res.json({ ok: true, reference: ref, wallets, notification });
  } catch (err) {
    await client.query('ROLLBACK');
    return res.status(500).json({ ok: false, error: `Bank withdrawal failed: ${err.message}` });
  } finally {
    client.release();
  }
}

app.post(
  ['/api/withdrawals/ngn', '/api/ngn/withdraw', '/api/withdrawals/bank', '/api/bank/withdraw'],
  authRequired,
  moneyLimiter,
  handleNgnWithdrawal
);

async function handleExternalDepositAddress(req, res) {
  const asset = String(req.body?.asset || 'USDT').toUpperCase();
  const network = String(req.body?.network || 'TRC20').toUpperCase();
  const suffix = crypto.randomBytes(6).toString('hex').toUpperCase();
  const address =
    network === 'ERC20' || network === 'BEP20'
      ? `0xNIKOFY${suffix}99A1`
      : network === 'BITCOIN'
        ? `bc1qnikofy${suffix.toLowerCase()}`
        : `TNIKOFY${suffix}X9`;
  return res.json({ ok: true, asset, network, address, reference: makeRef('ADDR') });
}

app.post('/api/crypto/external/address', authRequired, handleExternalDepositAddress);
app.post('/api/crypto/external/deposit-address', authRequired, handleExternalDepositAddress);

app.post(['/api/crypto/external/send', '/api/crypto/withdraw'], authRequired, moneyLimiter, async (req, res) => {
  const {
    asset,
    network,
    destinationAddress,
    toAddress,
    amountUsd,
    amountMinor,
    gasFeeMinor,
    passcode,
    totpCode,
    code,
    totp,
  } = req.body || {};
  const finalTotp = totpCode || code || totp || '';
  const sym = String(asset || 'USDT').toUpperCase();
  const dest = String(destinationAddress || toAddress || '').trim();
  const rawAmtMinor = amountMinor !== undefined ? Number(amountMinor) : Math.round(Number(amountUsd || 0) * 100);
  const rawGasMinor = gasFeeMinor === undefined ? 0 : Number(gasFeeMinor);

  if (
    !dest ||
    !Number.isSafeInteger(rawAmtMinor) ||
    rawAmtMinor <= 0 ||
    !Number.isSafeInteger(rawGasMinor) ||
    rawGasMinor < 0
  ) {
    return res.status(400).json({
      ok: false,
      error: 'Destination address, positive amount, and non-negative fee required.',
    });
  }
  const totalMinor = rawAmtMinor + rawGasMinor;

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const pinOk = await verifyPasscodeIfProvided(client, req.userId, passcode);
    if (!pinOk) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: 'Invalid 4-digit passcode.' });
    }

    const totpCheck = await verifyTotpRequirement(client, req.userId, finalTotp, {
      requireEvenIfDisabled: true,
    });
    if (!totpCheck.ok) {
      await client.query('ROLLBACK');
      return res.status(401).json(totpCheck);
    }

    await ensureDefaultWallets(client, req.userId);
    const locks = [{ userId: req.userId, asset: sym }];
    if (sym === 'USDC') locks.push({ userId: req.userId, asset: 'USDT' });
    await lockWalletsDeterministic(client, locks);

    let debit = await setWalletBalanceMinor(client, req.userId, sym, -totalMinor);
    let chargedAsset = sym;
    if (debit.rowCount === 0 && sym === 'USDC') {
      debit = await setWalletBalanceMinor(client, req.userId, 'USDT', -totalMinor);
      chargedAsset = 'USDT';
    }
    if (debit.rowCount === 0) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: `Insufficient ${chargedAsset} balance.` });
    }

    const completedAt = new Date();
    const ref = makeRef('EXT');
    const amtUsd = totalMinor / 100;
    const netLabel = network || 'TRC20';

    await client.query(
      `INSERT INTO ledger_entries (user_id, reference, entry_type, title, subtitle, amount_text, numeric_ngn, created_at)
       VALUES ($1, $2, 'EXTERNAL_CRYPTO', $3, $4, $5, 0, $6)`,
      [
        req.userId,
        ref,
        `External ${sym} Send (${netLabel})`,
        `To ${dest}`,
        `-$${amtUsd.toFixed(2)}`,
        completedAt,
      ]
    );

    const notification = await createNotification(client, {
      userId: req.userId,
      category: 'WITHDRAWAL',
      title: 'Crypto Withdrawal Sent',
      message: `$${amtUsd.toFixed(2)} (${chargedAsset} • ${netLabel}) sent to ${dest} on ${formatActionTime(completedAt)} (Ref: ${ref}).`,
      reference: ref,
      meta: {
        channel: 'EXTERNAL_CRYPTO',
        asset: chargedAsset,
        network: netLabel,
        destinationAddress: dest,
        amountUsd: amtUsd,
        completedAt: completedAt.toISOString(),
      },
      occurredAt: completedAt,
    });

    const wallets = await getUserWallets(client, req.userId);
    await client.query('COMMIT');
    return res.json({ ok: true, reference: ref, wallets, notification });
  } catch (err) {
    await client.query('ROLLBACK');
    return res.status(500).json({ ok: false, error: `External crypto withdrawal failed: ${err.message}` });
  } finally {
    client.release();
  }
});

// ============================================================================
// BILL PAYMENTS (VTPASS)
// ============================================================================
function makeVtpassRequestId() {
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Africa/Lagos',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  }).formatToParts(new Date());
  const get = (t) => parts.find((p) => p.type === t)?.value || '00';
  const stamp = `${get('year')}${get('month')}${get('day')}${get('hour')}${get('minute')}`;
  const suffix = crypto.randomBytes(4).toString('hex');
  return `${stamp}${suffix}`;
}

async function dispatchVtpassBill({ serviceID, billersCode, variationCode, amountNgn, phone, requestId }) {
  const baseUrl = String(process.env.VTPASS_BASE_URL || 'https://sandbox.vtpass.com/api').replace(/\/$/, '');
  const apiKey = String(process.env.VTPASS_API_KEY || '').trim();
  const secretKey = String(process.env.VTPASS_SECRET_KEY || '').trim();

  if (!apiKey || !secretKey) {
    return { liveMode: false, providerStatus: 'QUEUED_FOR_LIVE_PROVIDER', status: 'COMPLETED' };
  }

  const body = {
    request_id: requestId,
    serviceID: String(serviceID),
    billersCode: String(billersCode),
    phone: String(phone || billersCode),
    amount: Number(amountNgn),
  };
  if (variationCode) body.variation_code = String(variationCode);

  const resp = await fetch(`${baseUrl}/api/pay`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'api-key': apiKey,
      'secret-key': secretKey,
    },
    body: JSON.stringify(body),
  });
  const data = await resp.json().catch(() => ({}));
  const code = String(data?.code || '');
  if (!resp.ok || (code && code !== '000' && code !== '099')) {
    throw new Error(data?.response_description || 'VTpass bill payment failed.');
  }
  return {
    liveMode: true,
    providerStatus: code === '099' ? 'PROCESSING' : 'DELIVERED',
    status: code === '099' ? 'PENDING' : 'COMPLETED',
    vtpassCode: code,
    requestId,
  };
}

app.post('/api/bills/pay', authRequired, moneyLimiter, async (req, res) => {
  const {
    category,
    provider,
    serviceID,
    customerId,
    billersCode,
    phone,
    planCode,
    variationCode,
    planLabel,
    amountNgn,
    passcode,
  } = req.body || {};
  const amt = Number(amountNgn);
  const resolvedCustomer = String(customerId || billersCode || '').trim();
  const resolvedServiceId = String(serviceID || provider || '').trim().toLowerCase();
  if (!category || !resolvedServiceId || !resolvedCustomer || !Number.isFinite(amt) || !(amt > 0)) {
    return res.status(400).json({ ok: false, error: 'Bill category, provider, account/phone, and positive amount required.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const pinOk = await verifyPasscodeIfProvided(client, req.userId, passcode);
    if (!pinOk) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: 'Invalid 4-digit passcode.' });
    }

    await ensureDefaultWallets(client, req.userId);
    await lockWalletsDeterministic(client, [{ userId: req.userId, asset: 'NGN' }]);

    const minor = toSafeMinor(amt, 100);
    if (!minor) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: 'Invalid bill amount.' });
    }
    const debit = await setWalletBalanceMinor(client, req.userId, 'NGN', -minor);
    if (debit.rowCount === 0) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: 'Insufficient NGN balance for bill payment.' });
    }

    const vtpassRequestId = makeVtpassRequestId();
    const ref = makeRef('BILL');
    const providerResult = await dispatchVtpassBill({
      serviceID: resolvedServiceId,
      billersCode: resolvedCustomer,
      variationCode: variationCode || planCode || '',
      amountNgn: amt,
      phone: phone || resolvedCustomer,
      requestId: vtpassRequestId,
    });

    const desc = planLabel || planCode || '';
    await client.query(
      `INSERT INTO ledger_entries (user_id, reference, entry_type, title, subtitle, amount_text, numeric_ngn, status, meta_json)
       VALUES ($1, $2, 'BILL_PAYMENT', $3, $4, $5, $6, $7, $8)`,
      [
        req.userId,
        ref,
        `${resolvedServiceId.toUpperCase()} (${String(category).toUpperCase()})`,
        `${resolvedCustomer}${desc ? ` • ${desc}` : ''}`,
        `-${formatNgn(amt)}`,
        -amt,
        providerResult.status || 'COMPLETED',
        JSON.stringify({
          category,
          provider,
          serviceID: resolvedServiceId,
          customerId: resolvedCustomer,
          planCode,
          planLabel,
          amountNgn: amt,
          ...providerResult,
        }),
      ]
    );

    const wallets = await getUserWallets(client, req.userId);
    await client.query('COMMIT');
    return res.json({
      ok: true,
      reference: ref,
      requestId: vtpassRequestId,
      amountNgn: amt,
      wallets,
      ...providerResult,
    });
  } catch (err) {
    await client.query('ROLLBACK');
    return res.status(500).json({ ok: false, error: `Bill payment failed: ${err.message}` });
  } finally {
    client.release();
  }
});

// ============================================================================
// GIFT CARDS PORTAL & GSUBZ GAMING COINS TOP-UP
// ============================================================================
app.post('/api/gift-cards/submit', authRequired, async (req, res) => {
  const {
    brand,
    brandName,
    currency,
    cardType,
    faceValue,
    rateNgn,
    estimatedPayoutNgn,
    cardCode,
    cardImage,
  } = req.body || {};

  if (!brand || !(Number(faceValue) > 0) || !(Number(estimatedPayoutNgn) > 0)) {
    return res.status(400).json({ ok: false, error: 'Invalid gift card submission details.' });
  }
  const cardErr = validateImagePayload(cardImage, 'Gift card image');
  if (cardErr) {
    return res.status(400).json({ ok: false, error: cardErr });
  }

  const ref = makeRef('GC');
  try {
    await pool.query(
      `INSERT INTO gift_card_submissions
        (reference, user_id, brand, brand_name, currency, card_type, face_value, rate_ngn, estimated_payout_ngn, card_code, card_image_data, status)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'PENDING_OFFLINE_REDEMPTION')`,
      [
        ref,
        req.userId,
        String(brand).toUpperCase(),
        brandName || String(brand),
        String(currency || 'USD').toUpperCase(),
        String(cardType || 'E-CODE').toUpperCase(),
        Number(faceValue),
        Number(rateNgn || 1000),
        Number(estimatedPayoutNgn),
        cardCode || null,
        cardImage || null,
      ]
    );
    return res.json({ ok: true, id: ref, reference: ref, status: 'PENDING_OFFLINE_REDEMPTION' });
  } catch (err) {
    return res.status(500).json({ ok: false, error: `Could not save gift card submission: ${err.message}` });
  }
});

async function dispatchLiveGamingTopup({ gameCode, packCode, playerId, serverId, ref }) {
  const apiUrl = String(process.env.GAMING_API_URL || 'https://api.gsubz.com').replace(/\/$/, '');
  const apiKey = String(process.env.GAMING_API_KEY || '').trim();

  if (!apiKey) {
    return { liveMode: false, providerStatus: 'QUEUED_FOR_LIVE_PROVIDER' };
  }

  const form = new FormData();
  form.append('game', gameCode);
  form.append('package', packCode);
  form.append('playerId', playerId);
  if (serverId) form.append('serverId', serverId);
  form.append('requestID', ref);

  const resp = await fetch(`${apiUrl}/api/games/buy/`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${apiKey}` },
    body: form,
  });

  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || data.status === 'error' || Number(data.code) >= 400) {
    throw new Error(data?.message || data?.description || 'GSUBZ gaming top-up failed');
  }

  return {
    liveMode: true,
    providerStatus: data?.orderStatus || 'DELIVERED',
    providerData: data,
  };
}

const GAME_PACK_PRICES = {
  'codm-30-cp': 680, 'codm-80-cp': 1680, 'codm-420-cp': 8250, 'codm-880-cp': 16510, 'codm-2400-cp': 41010, 'codm-5000-cp': 82520,
  'ff-100-dia': 1590, 'ff-210-dia': 3180, 'ff-530-dia': 7940, 'ff-1080-dia': 15870, 'ff-2200-dia': 31730,
  'ef-105-coins': 1520, 'ef-315-coins': 4530, 'ef-525-coins': 7520, 'ef-1050-coins': 15010,
  'ef-2100-coins': 29020, 'ef-3150-coins': 41030, 'ef-5250-coins': 65920, 'ef-10500-coins': 130050,
  'pubg-60-uc': 1870, 'pubg-325-uc': 9020, 'pubg-660-uc': 17820,
  'rbx-400': 9460, 'rbx-800': 18480, 'rbx-1700': 37950,
};

app.post('/api/gaming/topup', authRequired, moneyLimiter, async (req, res) => {
  const { gameCode, packCode, packName, playerId, serverId, passcode } = req.body || {};
  const listedPrice = GAME_PACK_PRICES[String(packCode || '')];
  if (!listedPrice) {
    return res.status(400).json({ ok: false, error: 'This gaming pack is not available. Please refresh and try again.' });
  }
  const cleanBase = listedPrice;
  const cleanTotal = listedPrice;

  if (!gameCode || !playerId || !(cleanBase > 0)) {
    return res.status(400).json({ ok: false, error: 'Game, Player ID, and pack price are required.' });
  }

  const commissionNgn = Math.max(0, cleanTotal - cleanBase);
  const totalMinor = toSafeMinor(cleanTotal, 100);
  if (!totalMinor) {
    return res.status(400).json({ ok: false, error: 'Invalid gaming top-up amount.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const pinOk = await verifyPasscodeIfProvided(client, req.userId, passcode);
    if (!pinOk) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: 'Invalid 4-digit passcode.' });
    }

    await ensureDefaultWallets(client, req.userId);
    await lockWalletsDeterministic(client, [{ userId: req.userId, asset: 'NGN' }]);

    const debit = await setWalletBalanceMinor(client, req.userId, 'NGN', -totalMinor);
    if (debit.rowCount === 0) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: 'Insufficient NGN balance for gaming top-up.' });
    }

    const ref = makeRef('GAME');
    const providerResult = await dispatchLiveGamingTopup({
      gameCode,
      packCode,
      playerId,
      serverId,
      ref,
    });

    await client.query(
      `INSERT INTO ledger_entries (user_id, reference, entry_type, title, subtitle, amount_text, numeric_ngn, meta_json)
       VALUES ($1, $2, 'GAMING_TOPUP', $3, $4, $5, $6, $7)`,
      [
        req.userId,
        ref,
        `${packName || packCode || 'Gaming Coins'} Sent`,
        `${gameCode} • ID: ${playerId}`,
        `-${formatNgn(cleanTotal)}`,
        -cleanTotal,
        JSON.stringify({
          gameCode,
          packCode,
          packName,
          playerId,
          serverId,
          baseNgn: cleanBase,
          commissionNgn,
          totalNgn: cleanTotal,
          ...providerResult,
        }),
      ]
    );

    const wallets = await getUserWallets(client, req.userId);
    await client.query('COMMIT');
    return res.json({
      ok: true,
      reference: ref,
      baseNgn: cleanBase,
      commissionNgn,
      totalNgn: cleanTotal,
      wallets,
      ...providerResult,
    });
  } catch (err) {
    await client.query('ROLLBACK');
    return res.status(500).json({ ok: false, error: err.message || 'Gaming top-up failed.' });
  } finally {
    client.release();
  }
});

app.post('/api/webhooks/gsubz', (req, res) => {
  const expected = process.env.GSUBZ_WEBHOOK_SECRET;
  if (expected) {
    const provided = String(req.headers['x-gsubz-secret'] || req.headers['x-webhook-secret'] || '');
    if (!safeEqualPasscode(provided, expected)) {
      return res.status(401).json({ ok: false, error: 'Invalid webhook signature.' });
    }
  }
  console.log('GSUBZ webhook received:', JSON.stringify(req.body || {}));
  return res.status(200).json({ ok: true });
});

// ============================================================================
// OGA NIKO AI SUPPORT & TICKET ESCALATION
// ============================================================================
function makeTicketId() {
  const stamp = new Date().toISOString().slice(2, 10).replace(/-/g, '');
  const rand = crypto.randomBytes(2).toString('hex').toUpperCase();
  return `NKF-${stamp}-${rand}`;
}

function detectSupportIntent(text = '') {
  const t = String(text || '').toLowerCase();
  if (/vpn|proxy|403|blocked|connection/.test(t)) return 'VPN_LOGIN';
  if (/scam|thief|fake|opay|moniepoint|dm|otp/.test(t)) return 'SCAM_SAFETY';
  if (/nepa|meter|disco|token|dstv|gotv|airtime|data|bill|vtpass/.test(t)) return 'BILLS_TOKEN';
  if (/coin|cp|diamond|pubg|free fire|codm|efootball|game/.test(t)) return 'GAMING_TOPUP';
  if (/gift\s*card|steam|apple|itunes|amazon/.test(t)) return 'GIFT_CARD';
  if (/hang|stuck|pending|deposit|paystack|withdraw|transfer|p2p|missing|money|balance/.test(t)) return 'TX_ISSUE';
  if (/usdt|btc|eth|crypto|buy|sell|rate/.test(t)) return 'CRYPTO_TRADE';
  return 'GENERAL';
}

function buildFallbackOgaNikoReply({ intent, ticketId }) {
  const ticketLine = ticketId
    ? `\n\nTicket ID: **${ticketId}** — tap **Email Support** to send this to \`support@nikofy.ng\` with the Ticket ID in the subject.`
    : '';

  switch (intent) {
    case 'SCAM_SAFETY':
      return (
        'Abeg shine your eye well well! Oga Niko no go ever DM you first for WhatsApp or Telegram, ' +
        'and we no go ever ask for your password, 4-digit passcode, PIN, or 6-digit OTP. ' +
        'Only fund inside Nikofy—no personal OPay or Moniepoint account. If anybody disturb you, block am sharp sharp.'
      );
    case 'VPN_LOGIN':
      return (
        'No wahala, na security guard stop that login. Turn off your VPN, proxy, or private relay, ' +
        'switch to your normal mobile data or Wi-Fi, then try sign in again.' +
        ticketLine
      );
    case 'TX_ISSUE':
      return (
        'Ah sorry oga, no vex—money no dey just vanish for Nikofy. I no fit check bank or Paystack settlement directly from chat, ' +
        'so drop your reference number, amount, and time. I don open ticket for you so support fit trace am.' +
        ticketLine
      );
    case 'BILLS_TOKEN':
      return (
        'If NEPA token, data, or TV never drop, check **Ledger** first to see if e show pending or failed. ' +
        'Send your meter/smartcard/phone number and reference—no send PIN or OTP—make support check am.' +
        ticketLine
      );
    case 'GAMING_TOPUP':
      return (
        'For CODM, Free Fire, or eFootball top-up, confirm your Player ID / Server ID and pack name. ' +
        'If e delay, keep your reference handy so team fit verify with provider.' +
        ticketLine
      );
    case 'CRYPTO_TRADE':
      return (
        'Rates dey move, so no trust anybody wey quote random rate outside. Open **Assets** or **Trade** inside Nikofy to see the live rate before you buy or sell.'
      );
    default:
      return (
        'I hear you well well! Tell me wetin happen—deposit wey hang, NEPA token, VPN block, or P2P—plus any reference ID if you get am. ' +
        'Remember: never share password, passcode, or OTP.' +
        ticketLine
      );
  }
}

function buildTicketSummary(messages = [], intent = 'GENERAL', referenceCode = '') {
  const userMsgs = messages.filter((m) => m.role === 'user').map((m) => String(m.text || '').trim());
  const latest = userMsgs.slice(-3).join(' | ').slice(0, 500) || 'User requested support escalation.';
  return [
    `Intent: ${intent}`,
    referenceCode ? `Reference: ${referenceCode}` : 'Reference: Not provided',
    `Issue Summary: ${latest}`,
    'Suggested Action: Verify ledger/provider logs, confirm no PII/OTP was shared, and reply to user email.',
  ].join('\n');
}

async function maybeGenerateAiReply({ messages }) {
  const apiKey = String(process.env.SUPPORT_AI_API_KEY || '').trim();
  const baseUrl = String(process.env.SUPPORT_AI_BASE_URL || 'https://generativelanguage.googleapis.com/v1beta/openai').replace(/\/$/, '');
  const model = String(process.env.SUPPORT_AI_MODEL || 'gemini-3.8-flash').trim();
  if (!apiKey) return null;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 7000);
  try {
    const resp = await fetch(`${baseUrl}/chat/completions`, {
      method: 'POST',
      signal: controller.signal,
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model,
        temperature: 0.4,
        max_tokens: 280,
        messages: [
          {
            role: 'system',
            content:
              'You are Oga Niko, 24/7 AI support for Nikofy.ng. Speak clear English + natural Nigerian Pidgin. ' +
              'Never quote hardcoded crypto rates; tell users to check live rates in Assets/Trade. ' +
              'Never claim you checked bank/Paystack/VTpass logs or can issue refunds. ' +
              'NEVER ask for password, passcode, PIN, BVN/NIN, or OTP. Warn against scammers. ' +
              'Keep replies concise and direct users to email support@nikofy.ng with their Ticket ID for escalations.',
          },
          ...messages.slice(-8).map((m) => ({
            role: m.role === 'assistant' ? 'assistant' : 'user',
            content: String(m.text || '').slice(0, 1000),
          })),
        ],
      }),
    });
    if (!resp.ok) return null;
    const data = await resp.json().catch(() => ({}));
    const text = data?.choices?.[0]?.message?.content?.trim();
    return text || null;
  } catch (_) {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

app.post('/api/support/chat', supportChatLimiter, async (req, res) => {
  const rawMessages = Array.isArray(req.body?.messages) ? req.body.messages : [];
  const lastUserMsg = String(req.body?.message || rawMessages[rawMessages.length - 1]?.text || '').trim();
  const createTicket = Boolean(req.body?.createTicket);
  const referenceCode = String(req.body?.referenceCode || '').trim().slice(0, 120);
  const userEmail = String(req.body?.email || '').trim().toLowerCase().slice(0, 255) || null;

  if (!lastUserMsg) {
    return res.status(400).json({ ok: false, error: 'Please type your message for Oga Niko.' });
  }

  let userId = null;
  const authHeader = String(req.headers.authorization || '');
  if (authHeader.startsWith('Bearer ')) {
    try {
      const payload = jwt.verify(authHeader.slice(7).trim(), JWT_SECRET);
      userId = Number(payload?.userId) || null;
    } catch (_) {}
  }

  const normalizedMessages = rawMessages.length
    ? rawMessages.slice(-12).map((m) => ({
        role: m?.role === 'assistant' ? 'assistant' : 'user',
        text: String(m?.text || '').slice(0, 1200),
        at: m?.at || new Date().toISOString(),
      }))
    : [{ role: 'user', text: lastUserMsg.slice(0, 1200), at: new Date().toISOString() }];

  const intent = detectSupportIntent(lastUserMsg);
  const shouldOpenTicket = createTicket || intent === 'TX_ISSUE' || intent === 'BILLS_TOKEN';

  let ticketId = null;
  const aiSummary = buildTicketSummary(normalizedMessages, intent, referenceCode);

  if (shouldOpenTicket) {
    ticketId = makeTicketId();
    const subject = `${intent.replace(/_/g, ' ')} — ${lastUserMsg.slice(0, 80)}`;
    try {
      await pool.query(
        `INSERT INTO support_tickets
          (ticket_id, user_id, user_email, category, language_mode, subject, reference_code, ai_summary, transcript_json, status)
         VALUES ($1, $2, $3, $4, 'PIDGIN', $5, $6, $7, $8::jsonb, 'OPEN')`,
        [
          ticketId,
          userId,
          userEmail,
          intent,
          subject,
          referenceCode || null,
          aiSummary,
          JSON.stringify(normalizedMessages),
        ]
      );
    } catch (err) {
      console.error('/api/support/chat ticket insert error:', err);
      return res.status(500).json({
        ok: false,
        error: 'Could not save support ticket right now. Please try again.',
      });
    }
  }

  const aiReply =
    (await maybeGenerateAiReply({ messages: normalizedMessages })) ||
    buildFallbackOgaNikoReply({ intent, ticketId });

  return res.json({
    ok: true,
    assistant: 'Oga Niko',
    intent,
    reply: aiReply,
    ticketId,
    aiSummary,
    supportEmail: 'support@nikofy.ng',
  });
});

// ============================================================================
// SALES & ADMIN CONSOLE (STANDALONE PASSCODE GATE)
// ============================================================================
const SALES_ADMIN_PASSCODE = process.env.SALES_ADMIN_PASSCODE || '';
const ADMIN_GATE_SECRET = process.env.ADMIN_GATE_SECRET;
if (!ADMIN_GATE_SECRET || ADMIN_GATE_SECRET.length < 32 || ADMIN_GATE_SECRET === JWT_SECRET) {
  console.error('FATAL: ADMIN_GATE_SECRET must be set, >= 32 chars, and different from JWT_SECRET.');
  process.exit(1);
}
const GIFT_CARD_MARGIN_PCT = Math.max(0, Number(process.env.GIFT_CARD_MARGIN_PCT || 0));
const WITHDRAWAL_FEE_NGN = 30;

const ADMIN_FAIL_MAP = new Map();

function safeEqualPasscode(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length === 0 || bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function safeNumericExpr(textExpr) {
  return `
    CASE
      WHEN NULLIF(TRIM(COALESCE(${textExpr}, '')), '') ~ '^-?[0-9]+(\\.[0-9]+)?$'
      THEN NULLIF(TRIM(${textExpr}), '')::numeric
      ELSE NULL
    END
  `;
}

function ledgerNgnValueSql(alias = 'l') {
  const metaBuy = safeNumericExpr(`${alias}.meta_json->>'ngnAmount'`);
  const metaSell = safeNumericExpr(`${alias}.meta_json->>'ngnCredited'`);
  const metaTotal = safeNumericExpr(`${alias}.meta_json->>'totalNgn'`);
  const metaBase = safeNumericExpr(`${alias}.meta_json->>'amountNgn'`);
  return `
    CASE
      WHEN UPPER(TRIM(COALESCE(${alias}.entry_type, ''))) = 'BUY_CRYPTO'
        THEN COALESCE(ABS(${metaBuy}), ABS(COALESCE(${alias}.numeric_ngn, 0)), 0)
      WHEN UPPER(TRIM(COALESCE(${alias}.entry_type, ''))) = 'SELL_CRYPTO'
        THEN COALESCE(ABS(${metaSell}), ABS(COALESCE(${alias}.numeric_ngn, 0)), 0)
      ELSE COALESCE(ABS(COALESCE(${alias}.numeric_ngn, 0)), ABS(${metaTotal}), ABS(${metaBase}), 0)
    END
  `;
}

app.post('/api/admin/unlock', adminUnlockLimiter, async (req, res) => {
  try {
    const clientIp = String(req.headers['x-forwarded-for'] || req.ip || 'unknown').split(',')[0].trim();
    const lockRec = ADMIN_FAIL_MAP.get(clientIp);
    if (lockRec && lockRec.lockedUntil && lockRec.lockedUntil > Date.now()) {
      return res.status(429).json({ ok: false, error: 'Too many wrong passwords. Try again in 15 minutes.' });
    }

    const { passcode } = req.body || {};
    if (!SALES_ADMIN_PASSCODE || !safeEqualPasscode(passcode, SALES_ADMIN_PASSCODE)) {
      const fails = (lockRec?.fails || 0) + 1;
      ADMIN_FAIL_MAP.set(
        clientIp,
        fails >= 5
          ? { fails: 0, lockedUntil: Date.now() + 15 * 60 * 1000 }
          : { fails, lockedUntil: 0 }
      );
      return res.status(403).json({ ok: false, error: 'Invalid Sales department password.' });
    }

    ADMIN_FAIL_MAP.delete(clientIp);

    const adminToken = jwt.sign(
      {
        dept: 'SALES_ADMIN',
        scope: 'READ_AND_FREEZE_ONLY',
      },
      ADMIN_GATE_SECRET,
      { expiresIn: '4h' }
    );

    return res.json({ ok: true, adminToken, expiresInSeconds: 14400 });
  } catch (err) {
    console.error('/api/admin/unlock error:', err);
    return res.status(500).json({ ok: false, error: 'Could not unlock Sales admin session.' });
  }
});

function requireSalesAdmin(req, res, next) {
  const rawHeader = req.headers['x-admin-token'] || '';
  const token = String(rawHeader).startsWith('Bearer ')
    ? String(rawHeader).slice(7).trim()
    : String(rawHeader).trim();

  if (!token) {
    return res.status(401).json({ ok: false, error: 'Sales admin passcode session required.' });
  }

  try {
    const decoded = jwt.verify(token, ADMIN_GATE_SECRET);
    if (decoded.dept !== 'SALES_ADMIN' || decoded.scope !== 'READ_AND_FREEZE_ONLY') {
      return res.status(403).json({ ok: false, error: 'Forbidden.' });
    }
    req.salesAdmin = decoded;
    return next();
  } catch (_) {
    return res.status(401).json({ ok: false, error: 'Sales admin session expired. Enter password again.' });
  }
}

app.get('/api/admin/tickets/lookup', requireSalesAdmin, async (req, res) => {
  const q = String(req.query?.ticketId || req.query?.q || '').trim().slice(0, 120);
  if (!q) {
    return res.status(400).json({ ok: false, error: 'Enter a Ticket ID, email, or reference.' });
  }
  try {
    const escaped = q.replace(/[%_\\]/g, '\\$&');
    const pattern = `%${escaped}%`;
    const { rows } = await pool.query(
      `SELECT ticket_id, user_id, user_email, category, subject, reference_code, ai_summary, transcript_json, status, created_at
       FROM support_tickets
       WHERE LOWER(ticket_id) = LOWER($1)
          OR ticket_id ILIKE $2 ESCAPE '\\'
          OR COALESCE(user_email, '') ILIKE $2 ESCAPE '\\'
          OR COALESCE(reference_code, '') ILIKE $2 ESCAPE '\\'
       ORDER BY created_at DESC
       LIMIT 10`,
      [q, pattern]
    );
    if (!rows.length) {
      return res.status(404).json({ ok: false, error: 'No support ticket matched that search.' });
    }
    return res.json({ ok: true, tickets: rows, ticket: rows[0] });
  } catch (err) {
    console.error('/api/admin/tickets/lookup error:', err);
    return res.status(500).json({ ok: false, error: 'Failed to look up support ticket.' });
  }
});

app.get('/api/admin/overview', requireSalesAdmin, async (req, res) => {
  try {
    const { rows } = await pool.query(
      `SELECT id, email, phone, username, kyc_tier, kyc_status, account_status
       FROM users
       ORDER BY id DESC
       LIMIT 200`
    );

    const users = rows.map((u) => ({
      id: u.id,
      email: u.email,
      phone: u.phone,
      username: u.username,
      kycTier: u.kyc_tier,
      kycStatus: u.kyc_status,
      frozen: u.account_status === 'FROZEN',
    }));

    return res.json({
      ok: true,
      admin: { dept: req.salesAdmin.dept, scope: req.salesAdmin.scope },
      stats: {
        totalUsers: users.length,
        frozenUsers: users.filter((u) => u.frozen).length,
        pendingKyc: users.filter((u) => u.kycStatus === 'In Progress').length,
      },
      users,
    });
  } catch (err) {
    console.error('/api/admin/overview error:', err);
    return res.status(500).json({ ok: false, error: 'Failed to load admin overview.' });
  }
});

app.get('/api/admin/analytics', requireSalesAdmin, async (req, res) => {
  try {
    const rawDate = String(req.query?.date || '').trim();
    const targetDate = /^\d{4}-\d{2}-\d{2}$/.test(rawDate)
      ? rawDate
      : new Date().toLocaleDateString('en-CA', { timeZone: 'Africa/Lagos' });

    const valExpr = ledgerNgnValueSql('l');
    const typeExpr = `UPPER(TRIM(COALESCE(l.entry_type, '')))`;
    const tradeTypes = `('BUY_CRYPTO', 'SELL_CRYPTO', 'CRYPTO_BUY', 'CRYPTO_SELL', 'TRADE')`;
    const otherActivityTypes = `('GAMING_TOPUP', 'BILL_PAYMENT', 'P2P_SEND', 'P2P_RECEIVE', 'EXTERNAL_CRYPTO')`;
    const depositTypes = `('NGN_DEPOSIT', 'DEPOSIT')`;
    const withdrawTypes = `('NGN_WITHDRAW', 'WITHDRAW', 'EXTERNAL_CRYPTO')`;

    const overallRes = await pool.query(`
      WITH ledger_agg AS (
        SELECT
          COALESCE(SUM(${valExpr}), 0) AS ledger_total_ngn,
          COALESCE(SUM(CASE WHEN ${typeExpr} IN ${tradeTypes} THEN ${valExpr} ELSE 0 END), 0) AS crypto_trade_ngn,
          COALESCE(SUM(CASE WHEN ${typeExpr} IN ${otherActivityTypes} THEN ${valExpr} ELSE 0 END), 0) AS other_activity_ngn,
          COALESCE(SUM(CASE WHEN ${typeExpr} IN ${depositTypes} THEN ${valExpr} ELSE 0 END), 0) AS total_deposits_ngn,
          COALESCE(SUM(CASE WHEN ${typeExpr} IN ${withdrawTypes} THEN ${valExpr} ELSE 0 END), 0) AS total_withdrawals_ngn,
          COUNT(*)::int AS ledger_tx_count
        FROM ledger_entries l
      ),
      gc_agg AS (
        SELECT
          COALESCE(SUM(COALESCE(estimated_payout_ngn, face_value * COALESCE(rate_ngn, 1), 0)), 0) AS gc_volume_ngn,
          COUNT(*)::int AS gc_count
        FROM gift_card_submissions
      )
      SELECT
        (la.ledger_total_ngn + ga.gc_volume_ngn) AS total_volume_ngn,
        (la.crypto_trade_ngn + la.other_activity_ngn + ga.gc_volume_ngn) AS trading_activity_ngn,
        la.crypto_trade_ngn,
        ga.gc_volume_ngn AS gift_card_ngn,
        la.other_activity_ngn,
        la.total_deposits_ngn,
        la.total_withdrawals_ngn,
        (la.ledger_tx_count + ga.gc_count)::int AS total_tx_count
      FROM ledger_agg la CROSS JOIN gc_agg ga
    `);

    const rolling24hRes = await pool.query(`
      WITH ledger_24h AS (
        SELECT
          COALESCE(SUM(${valExpr}), 0) AS vol_24h,
          COALESCE(SUM(CASE WHEN ${typeExpr} IN ${depositTypes} THEN ${valExpr} ELSE 0 END), 0) AS dep_24h,
          COALESCE(SUM(CASE WHEN ${typeExpr} IN ${withdrawTypes} THEN ${valExpr} ELSE 0 END), 0) AS wdr_24h,
          COALESCE(SUM(CASE WHEN ${typeExpr} IN ${tradeTypes} OR ${typeExpr} IN ${otherActivityTypes} THEN ${valExpr} ELSE 0 END), 0) AS trd_24h,
          COUNT(*)::int AS cnt_24h
        FROM ledger_entries l
        WHERE COALESCE(l.created_at, NOW()) >= NOW() - INTERVAL '24 hours'
      ),
      gc_24h AS (
        SELECT
          COALESCE(SUM(COALESCE(estimated_payout_ngn, face_value * COALESCE(rate_ngn, 1), 0)), 0) AS gc_vol_24h,
          COUNT(*)::int AS gc_cnt_24h
        FROM gift_card_submissions
        WHERE COALESCE(created_at, NOW()) >= NOW() - INTERVAL '24 hours'
      )
      SELECT
        (l24.vol_24h + g24.gc_vol_24h) AS volume_24h_ngn,
        l24.dep_24h AS deposits_24h_ngn,
        l24.wdr_24h AS withdrawals_24h_ngn,
        (l24.trd_24h + g24.gc_vol_24h) AS trades_24h_ngn,
        (l24.cnt_24h + g24.gc_cnt_24h)::int AS tx_count_24h
      FROM ledger_24h l24 CROSS JOIN gc_24h g24
    `);

    const dateSummaryRes = await pool.query(
      `
      WITH ledger_day AS (
        SELECT
          COALESCE(SUM(${valExpr}), 0) AS day_vol,
          COALESCE(SUM(CASE WHEN ${typeExpr} IN ${depositTypes} THEN ${valExpr} ELSE 0 END), 0) AS day_dep,
          COALESCE(SUM(CASE WHEN ${typeExpr} IN ${withdrawTypes} THEN ${valExpr} ELSE 0 END), 0) AS day_wdr,
          COALESCE(SUM(CASE WHEN ${typeExpr} IN ${tradeTypes} OR ${typeExpr} IN ${otherActivityTypes} THEN ${valExpr} ELSE 0 END), 0) AS day_trd,
          COUNT(*)::int AS day_cnt
        FROM ledger_entries l
        WHERE DATE(COALESCE(l.created_at, NOW()) AT TIME ZONE 'Africa/Lagos') = $1::date
      ),
      gc_day AS (
        SELECT
          COALESCE(SUM(COALESCE(estimated_payout_ngn, face_value * COALESCE(rate_ngn, 1), 0)), 0) AS gc_day_vol,
          COUNT(*)::int AS gc_day_cnt
        FROM gift_card_submissions
        WHERE DATE(COALESCE(created_at, NOW()) AT TIME ZONE 'Africa/Lagos') = $1::date
      )
      SELECT
        (ld.day_vol + gd.gc_day_vol) AS date_total_ngn,
        ld.day_dep AS date_deposits_ngn,
        ld.day_wdr AS date_withdrawals_ngn,
        (ld.day_trd + gd.gc_day_vol) AS date_activity_ngn,
        (ld.day_cnt + gd.gc_day_cnt)::int AS date_tx_count
      FROM ledger_day ld CROSS JOIN gc_day gd
      `,
      [targetDate]
    );

    const dateEntriesRes = await pool.query(
      `
      SELECT * FROM (
        SELECT
          l.id,
          l.reference,
          l.entry_type,
          l.title,
          l.subtitle,
          l.amount_text,
          ${valExpr} AS numeric_ngn,
          l.status,
          COALESCE(l.created_at, NOW()) AS created_at
        FROM ledger_entries l
        WHERE DATE(COALESCE(l.created_at, NOW()) AT TIME ZONE 'Africa/Lagos') = $1::date
        UNION ALL
        SELECT
          g.id,
          g.reference,
          'GIFT_CARD'::varchar(40) AS entry_type,
          ('Gift Card: ' || COALESCE(g.brand_name, g.brand, 'Card'))::varchar(120) AS title,
          (COALESCE(g.card_type, 'E-CODE') || ' · ' || COALESCE(g.currency, 'USD') || ' ' || COALESCE(g.face_value, 0))::varchar(200) AS subtitle,
          ('₦' || TO_CHAR(COALESCE(g.estimated_payout_ngn, g.face_value * COALESCE(g.rate_ngn, 1), 0), 'FM999,999,990.00'))::varchar(64) AS amount_text,
          COALESCE(g.estimated_payout_ngn, g.face_value * COALESCE(g.rate_ngn, 1), 0) AS numeric_ngn,
          COALESCE(g.status, 'PENDING')::varchar(24) AS status,
          COALESCE(g.created_at, NOW())::timestamp AS created_at
        FROM gift_card_submissions g
        WHERE DATE(COALESCE(g.created_at, NOW()) AT TIME ZONE 'Africa/Lagos') = $1::date
      ) combined
      ORDER BY created_at DESC, id DESC
      LIMIT 100
      `,
      [targetDate]
    );

    return res.json({
      ok: true,
      overall: overallRes.rows[0],
      rolling24h: rolling24hRes.rows[0],
      selectedDate: targetDate,
      dateSummary: dateSummaryRes.rows[0],
      dateRecords: dateEntriesRes.rows,
    });
  } catch (err) {
    console.error('/api/admin/analytics error:', err);
    return res.status(500).json({ ok: false, error: `Failed to load volume analytics: ${err.message}` });
  }
});

function feeProfitSql(alias = 'l') {
  const t = `UPPER(TRIM(COALESCE(${alias}.entry_type, '')))`;
  return `CASE
    WHEN ${t} = 'BUY_CRYPTO' THEN 0.005 * ABS(COALESCE(${alias}.numeric_ngn, 0))
    WHEN ${t} = 'SELL_CRYPTO' THEN ABS(COALESCE(${alias}.numeric_ngn, 0)) * 0.005 / 0.995
    WHEN ${t} = 'NGN_WITHDRAW' THEN ${WITHDRAWAL_FEE_NGN}
    ELSE 0 END`;
}

app.get('/api/admin/earnings', requireSalesAdmin, async (req, res) => {
  try {
    const t = `UPPER(TRIM(COALESCE(l.entry_type, '')))`;
    const sum = async (since) => {
      const { rows } = await pool.query(`
        SELECT
          COALESCE(SUM(CASE WHEN ${t} IN ('BUY_CRYPTO', 'SELL_CRYPTO') THEN ${feeProfitSql('l')} ELSE 0 END), 0) AS crypto,
          COALESCE(SUM(CASE WHEN ${t} = 'NGN_WITHDRAW' THEN ${feeProfitSql('l')} ELSE 0 END), 0) AS wdr
        FROM ledger_entries l ${since ? `WHERE l.created_at >= ${since}` : ''}`);
      const g = await pool.query(
        `SELECT COALESCE(SUM(estimated_payout_ngn), 0) AS vol FROM gift_card_submissions ${since ? `WHERE created_at >= ${since}` : ''}`
      );
      const crypto = Number(rows[0].crypto);
      const wdr = Number(rows[0].wdr);
      const gc = (Number(g.rows[0].vol) * GIFT_CARD_MARGIN_PCT) / 100;
      return { gift_card_profit_ngn: gc, crypto_fee_ngn: crypto, withdrawal_fee_ngn: wdr, total_profit_ngn: gc + crypto + wdr };
    };
    return res.json({
      ok: true,
      overall: await sum(null),
      rolling24h: await sum(`NOW() - INTERVAL '24 hours'`),
      giftCardMarginPct: GIFT_CARD_MARGIN_PCT,
    });
  } catch (err) {
    console.error('/api/admin/earnings error:', err);
    return res.status(500).json({ ok: false, error: 'Failed to load earnings.' });
  }
});

app.get('/api/admin/ledger/daily', requireSalesAdmin, async (req, res) => {
  const ok = (v) => /^\d{4}-\d{2}-\d{2}$/.test(String(v || ''));
  const today = new Date().toLocaleDateString('en-CA', { timeZone: 'Africa/Lagos' });
  const to = ok(req.query?.to) ? String(req.query.to) : today;
  const from = ok(req.query?.from) ? String(req.query.from) : '2024-01-01';
  try {
    const { rows } = await pool.query(
      `WITH ev AS (
         SELECT ((l.created_at AT TIME ZONE 'UTC') AT TIME ZONE 'Africa/Lagos')::date AS day,
                ${ledgerNgnValueSql('l')} AS vol,
                ${feeProfitSql('l')} AS profit
         FROM ledger_entries l
         UNION ALL
         SELECT ((g.created_at AT TIME ZONE 'UTC') AT TIME ZONE 'Africa/Lagos')::date,
                COALESCE(g.estimated_payout_ngn, 0),
                COALESCE(g.estimated_payout_ngn, 0) * $3::numeric / 100.0
         FROM gift_card_submissions g
       )
       SELECT day::text AS date, COUNT(*)::int AS count,
              COALESCE(SUM(vol), 0) AS volume_ngn, COALESCE(SUM(profit), 0) AS net_profit_ngn
       FROM ev WHERE day BETWEEN $1::date AND $2::date
       GROUP BY day ORDER BY day DESC`,
      [from, to, GIFT_CARD_MARGIN_PCT]
    );
    return res.json({ ok: true, rows });
  } catch (err) {
    console.error('/api/admin/ledger/daily error:', err);
    return res.status(500).json({ ok: false, error: 'Failed to load the daily ledger.' });
  }
});

app.get('/api/admin/invoices/lookup', requireSalesAdmin, async (req, res) => {
  const ref = String(req.query?.ref || '').trim().slice(0, 64);
  if (!ref) return res.status(400).json({ ok: false, error: 'Enter an invoice or reference number.' });
  const build = (cond) => `
    SELECT l.reference, l.entry_type, l.title, l.subtitle, l.amount_text, l.numeric_ngn, l.status, l.created_at,
           u.id AS uid, u.username, u.email, u.phone, u.full_name, u.kyc_tier
    FROM ledger_entries l JOIN users u ON u.id = l.user_id WHERE ${cond('l')}
    UNION ALL
    SELECT g.reference, 'GIFT_CARD', 'Gift Card: ' || g.brand_name, g.card_type || ' · ' || g.currency || ' ' || g.face_value,
           '₦' || TO_CHAR(g.estimated_payout_ngn, 'FM999,999,990.00'), g.estimated_payout_ngn, g.status, g.created_at,
           u.id, u.username, u.email, u.phone, u.full_name, u.kyc_tier
    FROM gift_card_submissions g JOIN users u ON u.id = g.user_id WHERE ${cond('g')}
    ORDER BY created_at DESC LIMIT 1`;
  try {
    let { rows } = await pool.query(build((a) => `LOWER(${a}.reference) = LOWER($1)`), [ref]);
    if (!rows.length) {
      rows = (await pool.query(build((a) => `${a}.reference ILIKE $1`), [`%${ref.replace(/[%_\\]/g, '')}%`])).rows;
    }
    if (!rows.length) return res.status(404).json({ ok: false, error: 'No transaction found for that reference.' });
    const r = rows[0];
    return res.json({
      ok: true,
      transaction: {
        reference: r.reference, type: r.entry_type, title: r.title, subtitle: r.subtitle,
        amount_text: r.amount_text, numeric_ngn: r.numeric_ngn, status: r.status, created_at: r.created_at,
      },
      user: { id: r.uid, username: r.username, email: r.email, phone: r.phone, fullName: r.full_name, kycTier: r.kyc_tier },
    });
  } catch (err) {
    console.error('/api/admin/invoices/lookup error:', err);
    return res.status(500).json({ ok: false, error: 'Invoice lookup failed.' });
  }
});

app.get('/api/admin/users/:id/inspect', requireSalesAdmin, async (req, res) => {
  const userId = Number(req.params.id);
  if (!Number.isInteger(userId) || userId <= 0) {
    return res.status(400).json({ ok: false, error: 'Valid user ID required.' });
  }

  const client = await pool.connect();
  try {
    const { rows: uRows } = await client.query(
      `SELECT id, email, phone, username, kyc_tier, kyc_status, account_status, created_at
       FROM users WHERE id = $1`,
      [userId]
    );
    if (!uRows.length) {
      return res.status(404).json({ ok: false, error: 'User not found.' });
    }

    await ensureDefaultWallets(client, userId);
    const wallets = await getUserWallets(client, userId);

    const valExpr = ledgerNgnValueSql('l');
    const typeExpr = `UPPER(TRIM(COALESCE(l.entry_type, '')))`;
    const tradeTypes = `('BUY_CRYPTO', 'SELL_CRYPTO', 'CRYPTO_BUY', 'CRYPTO_SELL', 'TRADE')`;
    const otherActivityTypes = `('GAMING_TOPUP', 'BILL_PAYMENT', 'P2P_SEND', 'P2P_RECEIVE', 'EXTERNAL_CRYPTO')`;
    const depositTypes = `('NGN_DEPOSIT', 'DEPOSIT')`;

    const { rows: statsRows } = await client.query(
      `
      WITH u_ledger AS (
        SELECT
          COALESCE(SUM(CASE WHEN ${typeExpr} IN ${tradeTypes} OR ${typeExpr} IN ${otherActivityTypes} THEN ${valExpr} ELSE 0 END), 0) AS ledger_trade_vol_ngn,
          COUNT(*) FILTER (WHERE ${typeExpr} IN ${depositTypes})::int AS deposit_count,
          COALESCE(SUM(CASE WHEN ${typeExpr} IN ${depositTypes} THEN ${valExpr} ELSE 0 END), 0) AS total_deposited_ngn
        FROM ledger_entries l
        WHERE l.user_id = $1
      ),
      u_gc AS (
        SELECT COALESCE(SUM(COALESCE(estimated_payout_ngn, face_value * COALESCE(rate_ngn, 1), 0)), 0) AS gc_vol_ngn
        FROM gift_card_submissions
        WHERE user_id = $1
      )
      SELECT
        (ul.ledger_trade_vol_ngn + ug.gc_vol_ngn) AS trading_volume_ngn,
        ul.deposit_count,
        ul.total_deposited_ngn
      FROM u_ledger ul CROSS JOIN u_gc ug
      `,
      [userId]
    );

    const u = uRows[0];
    const s = statsRows[0] || {};
    return res.json({
      ok: true,
      user: {
        id: u.id,
        email: u.email,
        phone: u.phone,
        username: u.username,
        kycTier: u.kyc_tier,
        kycStatus: u.kyc_status,
        frozen: u.account_status === 'FROZEN',
        createdAt: u.created_at,
      },
      wallets,
      metrics: {
        tradingVolumeNgn: Number(s.trading_volume_ngn || 0),
        depositCount: Number(s.deposit_count || 0),
        totalDepositedNgn: Number(s.total_deposited_ngn || 0),
      },
    });
  } catch (err) {
    console.error('/api/admin/users/:id/inspect error:', err);
    return res.status(500).json({ ok: false, error: 'Failed to inspect user account.' });
  } finally {
    client.release();
  }
});

app.patch('/api/admin/users/:id/freeze', requireSalesAdmin, async (req, res) => {
  const userId = Number(req.params.id);
  const frozen = Boolean(req.body?.frozen);
  if (!Number.isInteger(userId) || userId <= 0) {
    return res.status(400).json({ ok: false, error: 'Valid user ID required.' });
  }

  try {
    const nextStatus = frozen ? 'FROZEN' : 'ACTIVE';
    const { rowCount } = await pool.query(
      `UPDATE users SET account_status = $1 WHERE id = $2`,
      [nextStatus, userId]
    );
    if (!rowCount) {
      return res.status(404).json({ ok: false, error: 'User not found.' });
    }
    return res.json({ ok: true, id: userId, frozen });
  } catch (err) {
    console.error('/api/admin/users/:id/freeze error:', err);
    return res.status(500).json({ ok: false, error: 'Could not update account freeze status.' });
  }
});

// Customer Support Desk HTML route
app.get(['/supportpanel', '/supportpanel.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'supportpanel.html')); // adjust folder if your HTML files live at root
});

// Periodically prune expired rate-limit buckets to bound memory usage
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of RATE_BUCKETS.entries()) {
    if (v.resetAt <= now) RATE_BUCKETS.delete(k);
  }
}, 10 * 60 * 1000).unref();

// Hourly DB hygiene: delete expired/used OTPs (>24h) and old idempotency keys (>7d)
setInterval(() => {
  pool
    .query(`DELETE FROM email_otps WHERE (used = TRUE OR expires_at < NOW()) AND created_at < NOW() - INTERVAL '24 hours'`)
    .catch(() => {});
  pool
    .query(`DELETE FROM idempotency_keys WHERE created_at < NOW() - INTERVAL '7 days'`)
    .catch(() => {});
}, 60 * 60 * 1000).unref();

// Catch-all JSON error handler (prevents raw stack traces from leaking)
app.use((err, req, res, next) => {
  console.error('Unhandled server error:', err);
  if (res.headersSent) return next(err);
  return res.status(500).json({ ok: false, error: 'An unexpected error occurred.' });
});

initDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Nikofy.ng backend listening on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error('Failed to initialize database:', err);
    process.exit(1);
  });
