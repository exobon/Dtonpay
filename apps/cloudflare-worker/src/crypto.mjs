// Exact BigInt TON / nanoTON math, CRC16-XMODEM validation, WebCrypto JWT/PBKDF2, and Telegram initData verification.

export const NANO_PER_TON = 1_000_000_000n;

export function tonToNano(input) {
  const s = String(input ?? '').trim();
  if (!/^\d+(?:\.\d+)?$/.test(s)) {
    throw new Error('Invalid TON amount. Use a non-negative decimal string (up to 9 decimals).');
  }
  const [w = '0', f = ''] = s.split('.');
  if (f.length > 9) {
    throw new Error('TON amount exceeds 9 decimal places (rounding rejected).');
  }
  return BigInt(w) * NANO_PER_TON + BigInt(f.padEnd(9, '0'));
}

export function nanoToTon(val) {
  const n = BigInt(val ?? 0);
  const neg = n < 0n;
  const abs = neg ? -n : n;
  const whole = abs / NANO_PER_TON;
  const frac = (abs % NANO_PER_TON).toString().padStart(9, '0').replace(/0+$/, '');
  return `${neg ? '-' : ''}${whole}${frac ? '.' + frac : ''}`;
}

export function crc16Xmodem(bytes) {
  let crc = 0;
  for (const b of bytes) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) {
      crc = (crc & 0x8000) !== 0 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc;
}

export function validateTonAddress(addr) {
  const s = String(addr ?? '').trim();
  if (!s) return { valid: false, reason: 'Wallet address cannot be empty.' };
  if (/^(0|-1):[0-9a-fA-F]{64}$/.test(s)) {
    return { valid: true, normalized: s.toLowerCase() };
  }
  const urlSafe = s.replace(/\+/g, '-').replace(/\//g, '_');
  if (!/^[A-Za-z0-9_-]{48}$/.test(urlSafe)) {
    return { valid: false, reason: 'Expected 48-char TON address (UQ.../EQ...) or raw 0:...' };
  }
  try {
    const b64 = urlSafe.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(b64);
    if (bin.length !== 36) return { valid: false, reason: 'Invalid address byte length.' };
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    if (![0x11, 0x51, 0x91, 0xd1].includes(bytes[0])) {
      return { valid: false, reason: 'Unsupported TON address tag.' };
    }
    if (bytes[1] !== 0x00 && bytes[1] !== 0xff) {
      return { valid: false, reason: 'Invalid workchain.' };
    }
    const expected = crc16Xmodem(bytes.slice(0, 34));
    const actual = ((bytes[34] << 8) | bytes[35]) & 0xffff;
    if (expected !== actual) return { valid: false, reason: 'TON address checksum failed.' };
    return { valid: true, normalized: urlSafe };
  } catch {
    return { valid: false, reason: 'Could not decode TON address.' };
  }
}

export function b64urlEncode(bytes) {
  let str = '';
  for (const b of bytes) str += String.fromCharCode(b);
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function b64urlDecode(str) {
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(str.length / 4) * 4, '=');
  const bin = atob(b64);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export async function hmacSign(data, secret) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(data));
  return b64urlEncode(new Uint8Array(sig));
}

export function getJwtSecret(env) {
  return env?.JWT_SECRET && env.JWT_SECRET.length >= 32 ? env.JWT_SECRET : null;
}

export async function signJwt(payload, secret, ttlSec = 43200) {
  const enc = new TextEncoder();
  const header = b64urlEncode(enc.encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
  const body = b64urlEncode(
    enc.encode(
      JSON.stringify({
        ...payload,
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + ttlSec,
      }),
    ),
  );
  const sig = await hmacSign(`${header}.${body}`, secret);
  return `${header}.${body}.${sig}`;
}

export async function verifyJwt(token, secret) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return null;
  const expected = await hmacSign(`${parts[0]}.${parts[1]}`, secret);
  if (!timingSafeEqualStr(expected, parts[2])) return null;
  try {
    const json = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1])));
    if (!json.exp || json.exp < Math.floor(Date.now() / 1000)) return null;
    return json;
  } catch {
    return null;
  }
}

export async function hashPassword(password, saltHex) {
  const enc = new TextEncoder();
  const salt = saltHex
    ? Uint8Array.from(saltHex.match(/.{1,2}/g).map((h) => parseInt(h, 16)))
    : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, [
    'deriveBits',
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    key,
    256,
  );
  const toHex = (u8) => [...u8].map((b) => b.toString(16).padStart(2, '0')).join('');
  return `pbkdf2$${toHex(salt)}$${toHex(new Uint8Array(bits))}`;
}

export async function verifyPassword(password, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 3 || parts[0] !== 'pbkdf2') return false;
  const computed = await hashPassword(password, parts[1]);
  return timingSafeEqualStr(computed, stored);
}

export async function verifyTelegramInitData(initData, botToken) {
  if (!initData || !botToken) return null;
  const params = new URLSearchParams(initData);
  const hash = params.get('hash');
  if (!hash || !/^[0-9a-fA-F]{64}$/.test(hash)) return null;
  params.delete('hash');
  const dataCheckString = [...params.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([k, v]) => `${k}=${v}`)
    .join('\n');
  const enc = new TextEncoder();
  const webKey = await crypto.subtle.importKey(
    'raw',
    enc.encode('WebAppData'),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const secretKey = await crypto.subtle.sign('HMAC', webKey, enc.encode(botToken));
  const hmacKey = await crypto.subtle.importKey(
    'raw',
    secretKey,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', hmacKey, enc.encode(dataCheckString));
  const computedHex = [...new Uint8Array(sig)]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  if (!timingSafeEqualStr(computedHex, hash.toLowerCase())) return null;
  const authDate = Number(params.get('auth_date') || 0);
  if (!authDate || Math.abs(Date.now() / 1000 - authDate) > 86400) return null;
  try {
    const user = JSON.parse(params.get('user') || 'null');
    return user?.id ? user : null;
  } catch {
    return null;
  }
}
