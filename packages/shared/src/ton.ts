export const NANO_PER_TON = 1_000_000_000n;
export const MAX_TON_DECIMALS = 9;

const STRICT_DECIMAL_REGEX = /^\d+(?:\.\d+)?$/;
const RAW_TON_ADDRESS_REGEX = /^(0|-1):[0-9a-fA-F]{64}$/;
const FRIENDLY_TON_ADDRESS_REGEX = /^[A-Za-z0-9_-]{48}$/;

/**
 * Converts a decimal TON string (e.g. "0.003", "150", "1.123456789") into integer nanoTON (bigint).
 * Rejects floating-point numbers, scientific notation, negative values, and more than 9 decimal places.
 */
export function tonToNano(input: string): bigint {
  if (typeof input !== 'string') {
    throw new Error('TON amount must be provided as a decimal string');
  }
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error('TON amount cannot be empty');
  }
  if (!STRICT_DECIMAL_REGEX.test(trimmed)) {
    throw new Error(
      `Invalid TON amount "${input}". Expected a non-negative decimal string with up to ${MAX_TON_DECIMALS} decimal places.`,
    );
  }

  const [wholePart = '0', fracPart = ''] = trimmed.split('.');
  if (fracPart.length > MAX_TON_DECIMALS) {
    throw new Error(
      `TON amount "${input}" exceeds maximum precision of ${MAX_TON_DECIMALS} decimal places (rounding is rejected).`,
    );
  }

  const paddedFrac = fracPart.padEnd(MAX_TON_DECIMALS, '0');
  const whole = BigInt(wholePart);
  const frac = BigInt(paddedFrac);
  return whole * NANO_PER_TON + frac;
}

/**
 * Safely parses a string or bigint representing integer nanoTON.
 */
export function parseNanoTon(input: string | bigint): bigint {
  if (typeof input === 'bigint') {
    return input;
  }
  if (typeof input !== 'string' || !/^-?\d+$/.test(input.trim())) {
    throw new Error(`Invalid integer nanoTON value: "${String(input)}"`);
  }
  return BigInt(input.trim());
}

/**
 * Formats an integer nanoTON amount into a human-readable TON decimal string without precision loss.
 * Strips unnecessary trailing fractional zeros unless `fixedDecimals` is provided.
 */
export function nanoToTon(
  nanoInput: bigint | string,
  options?: { trimTrailingZeros?: boolean; suffix?: boolean },
): string {
  const nano = parseNanoTon(nanoInput);
  const trim = options?.trimTrailingZeros ?? true;
  const suffix = options?.suffix ?? false;

  const isNegative = nano < 0n;
  const abs = isNegative ? -nano : nano;
  const whole = abs / NANO_PER_TON;
  const frac = (abs % NANO_PER_TON).toString().padStart(MAX_TON_DECIMALS, '0');

  let formattedFrac = frac;
  if (trim) {
    formattedFrac = frac.replace(/0+$/, '');
  }

  const sign = isNegative ? '-' : '';
  const body = formattedFrac.length > 0 ? `${sign}${whole.toString()}.${formattedFrac}` : `${sign}${whole.toString()}`;
  return suffix ? `${body} TON` : body;
}

/**
 * Calculates CRC16-CCITT (XModem) checksum used by TON user-friendly addresses.
 */
function crc16Xmodem(data: Uint8Array): number {
  let crc = 0;
  for (const byte of data) {
    crc ^= byte << 8;
    for (let i = 0; i < 8; i++) {
      if ((crc & 0x8000) !== 0) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc;
}

const BASE64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/**
 * Decodes standard or URL-safe Base64 (length 48 -> 36 bytes) into a Uint8Array
 * without relying on DOM `atob` or Node `Buffer`.
 */
function decodeBase64Url48(input: string): Uint8Array | null {
  try {
    const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
    if (normalized.length !== 48) return null;
    const bytes = new Uint8Array(36);
    let outIdx = 0;
    for (let i = 0; i < 48; i += 4) {
      const c1 = BASE64_CHARS.indexOf(normalized[i]!);
      const c2 = BASE64_CHARS.indexOf(normalized[i + 1]!);
      const c3 = BASE64_CHARS.indexOf(normalized[i + 2]!);
      const c4 = BASE64_CHARS.indexOf(normalized[i + 3]!);
      if (c1 < 0 || c2 < 0 || c3 < 0 || c4 < 0) return null;
      bytes[outIdx++] = (c1 << 2) | (c2 >> 4);
      bytes[outIdx++] = ((c2 & 15) << 4) | (c3 >> 2);
      bytes[outIdx++] = ((c3 & 3) << 6) | c4;
    }
    return bytes;
  } catch {
    return null;
  }
}

export interface TonAddressValidationResult {
  valid: boolean;
  format?: 'raw' | 'friendly';
  normalized?: string;
  reason?: string;
}

/**
 * Validates a TON wallet address (raw `workchain:hex` or 48-char user-friendly base64/base64url with CRC16 check).
 */
export function validateTonAddress(address: string): TonAddressValidationResult {
  const trimmed = address.trim();
  if (!trimmed) {
    return { valid: false, reason: 'Wallet address cannot be empty.' };
  }

  if (RAW_TON_ADDRESS_REGEX.test(trimmed)) {
    return {
      valid: true,
      format: 'raw',
      normalized: trimmed.toLowerCase(),
    };
  }

  // Allow standard base64 characters too by normalizing +/ to -_
  const urlSafe = trimmed.replace(/\+/g, '-').replace(/\//g, '_');
  if (!FRIENDLY_TON_ADDRESS_REGEX.test(urlSafe)) {
    return {
      valid: false,
      reason:
        'Wallet address must be a valid 48-character user-friendly TON address (e.g. UQ... or EQ...) or raw address (0:...).',
    };
  }

  const bytes = decodeBase64Url48(urlSafe);
  if (!bytes) {
    return { valid: false, reason: 'Wallet address could not be decoded as valid Base64.' };
  }

  const tag = bytes[0]!;
  // Valid tags: 0x11 (bounceable mainnet), 0x51 (non-bounceable mainnet), 0x91 (bounceable testnet), 0xd1 (non-bounceable testnet)
  const validTags = new Set([0x11, 0x51, 0x91, 0xd1]);
  if (!validTags.has(tag)) {
    return {
      valid: false,
      reason: 'Unsupported TON address tag byte.',
    };
  }

  const workchain = bytes[1]!;
  if (workchain !== 0x00 && workchain !== 0xff) {
    return {
      valid: false,
      reason: 'TON address workchain must be 0 (basechain) or -1 (masterchain).',
    };
  }

  const payload = bytes.slice(0, 34);
  const expectedCrc = crc16Xmodem(payload);
  const actualCrc = ((bytes[34]! << 8) | bytes[35]!) & 0xffff;
  if (expectedCrc !== actualCrc) {
    return {
      valid: false,
      reason: 'TON address checksum (CRC16) verification failed.',
    };
  }

  return {
    valid: true,
    format: 'friendly',
    normalized: urlSafe,
  };
}
