const crypto = require('crypto');

const CACHE_TTL_MS = Number(process.env.VPN_CACHE_TTL_MS || 15 * 60 * 1000);
const ipCache = new Map();

function normalizeIp(rawIp = '') {
  let ip = String(rawIp || '').trim();
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  if (ip === '::1') return '127.0.0.1';
  return ip;
}

function isPrivateOrLocalIp(ip) {
  return (
    ip === '127.0.0.1' ||
    ip === 'localhost' ||
    ip.startsWith('10.') ||
    ip.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(ip) ||
    ip.startsWith('fc') ||
    ip.startsWith('fd') ||
    ip.startsWith('fe80:')
  );
}

function getCached(ip) {
  const entry = ipCache.get(ip);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    ipCache.delete(ip);
    return null;
  }
  return entry.value;
}

function setCached(ip, value) {
  if (ipCache.size > 5000) {
    const oldestKey = ipCache.keys().next().value;
    if (oldestKey) ipCache.delete(oldestKey);
  }
  ipCache.set(ip, { value, expiresAt: Date.now() + CACHE_TTL_MS });
}

async function fetchWithTimeout(url, timeoutMs = 3500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function checkIpWithIpqs(ip, apiKey) {
  const strictness = Number(process.env.IPQS_STRICTNESS || 1);
  const threshold = Number(process.env.VPN_FRAUD_THRESHOLD || 85);
  const url = `https://ipqualityscore.com/api/json/ip/${encodeURIComponent(apiKey)}/${encodeURIComponent(ip)}?strictness=${strictness}&allow_public_access_points=true`;
  const res = await fetchWithTimeout(url);
  if (!res.ok) throw new Error(`IPQS HTTP ${res.status}`);
  const data = await res.json();
  if (data.success === false) throw new Error(data.message || 'IPQS lookup failed');

  const reasons = [];
  if (data.vpn) reasons.push('vpn');
  if (data.proxy) reasons.push('proxy');
  if (data.tor) reasons.push('tor');
  if (data.active_vpn) reasons.push('active_vpn');
  if (data.active_tor) reasons.push('active_tor');
  if (Number(data.fraud_score || 0) >= threshold) reasons.push('high_fraud_score');

  return {
    provider: 'ipqs',
    blocked: reasons.length > 0,
    reasons,
    fraudScore: Number(data.fraud_score || 0),
    country: data.country_code || null,
    isp: data.ISP || null,
  };
}

async function checkIpWithIpinfo(ip, token) {
  const url = `https://ipinfo.io/${encodeURIComponent(ip)}/privacy?token=${encodeURIComponent(token)}`;
  const res = await fetchWithTimeout(url);
  if (!res.ok) throw new Error(`IPinfo HTTP ${res.status}`);
  const data = await res.json();

  const reasons = [];
  if (data.vpn) reasons.push('vpn');
  if (data.proxy) reasons.push('proxy');
  if (data.tor) reasons.push('tor');
  if (data.relay) reasons.push('relay');
  if (process.env.BLOCK_HOSTING_IPS === 'true' && data.hosting) reasons.push('hosting');

  return {
    provider: 'ipinfo',
    blocked: reasons.length > 0,
    reasons,
    fraudScore: reasons.length ? 90 : 0,
    country: data.country || null,
    isp: data.service || null,
  };
}

async function evaluateConnectionRisk(ip) {
  const cleanIp = normalizeIp(ip);
  if (!cleanIp || isPrivateOrLocalIp(cleanIp)) {
    return { blocked: false, reasons: [], provider: 'local', fraudScore: 0 };
  }

  const cached = getCached(cleanIp);
  if (cached) return cached;

  const ipqsKey = process.env.IPQS_API_KEY;
  const ipinfoToken = process.env.IPINFO_TOKEN;
  const failOpen = String(process.env.VPN_BLOCK_FAIL_OPEN || 'false').toLowerCase() === 'true';

  try {
    let result;
    if (ipqsKey) {
      result = await checkIpWithIpqs(cleanIp, ipqsKey);
    } else if (ipinfoToken) {
      result = await checkIpWithIpinfo(cleanIp, ipinfoToken);
    } else {
      // No external provider configured yet: do not block legitimate users blindly
      return { blocked: false, reasons: ['unconfigured'], provider: 'none', fraudScore: 0 };
    }
    setCached(cleanIp, result);
    return result;
  } catch (err) {
    console.warn('[ConnectionGuard] lookup failed:', err.message);
    return {
      blocked: !failOpen,
      reasons: ['lookup_error'],
      provider: 'error',
      fraudScore: 0,
      error: err.message,
    };
  }
}

function createLoginConnectionGuard({ pool } = {}) {
  return async function loginConnectionGuard(req, res, next) {
    if (String(process.env.ENABLE_VPN_BLOCK || 'true').toLowerCase() === 'false') {
      return next();
    }

    const ip = normalizeIp(req.ip || req.socket?.remoteAddress || '');
    const assessment = await evaluateConnectionRisk(ip);

    if (!assessment.blocked) {
      req.connectionAssessment = assessment;
      return next();
    }

    const incidentId = `SEC-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
    if (pool) {
      pool.query(
        `INSERT INTO security_connection_blocks (incident_id, ip_address, user_agent, provider, reasons, fraud_score, path)
         VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7)`,
        [
          incidentId,
          ip,
          String(req.headers['user-agent'] || '').slice(0, 300),
          assessment.provider,
          JSON.stringify(assessment.reasons || []),
          assessment.fraudScore || 0,
          req.originalUrl || req.path,
        ]
      ).catch(() => {});
    }

    return res.status(403).json({
      ok: false,
      code: 'INSECURE_CONNECTION_BLOCKED',
      incidentId,
      error:
        'For your security, Nikofy does not allow sign-in over a VPN, proxy, Tor, or suspicious network. Please turn off your VPN and try again on your normal mobile data or Wi-Fi.',
    });
  };
}

module.exports = {
  createLoginConnectionGuard,
  evaluateConnectionRisk,
};
