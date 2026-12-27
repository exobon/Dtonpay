import { describe, expect, it } from 'vitest';
import { nanoToTon, parseNanoTon, tonToNano, validateTonAddress } from './ton.js';

describe('TON / nanoTON conversions', () => {
  it('converts valid decimal TON strings into exact integer nanoTON', () => {
    expect(tonToNano('0')).toBe(0n);
    expect(tonToNano('0.003')).toBe(3_000_000n);
    expect(tonToNano('0.005')).toBe(5_000_000n);
    expect(tonToNano('1')).toBe(1_000_000_000n);
    expect(tonToNano('150')).toBe(150_000_000_000n);
    expect(tonToNano('1000')).toBe(1_000_000_000_000n);
    expect(tonToNano('1.123456789')).toBe(1_123_456_789n);
    expect(tonToNano('  0.000000001  ')).toBe(1n);
  });

  it('rejects amounts requiring rounding (> 9 decimal places)', () => {
    expect(() => tonToNano('0.0000000001')).toThrow(/precision/i);
    expect(() => tonToNano('1.1234567891')).toThrow(/precision/i);
  });

  it('rejects negative values, scientific notation, and invalid strings', () => {
    expect(() => tonToNano('-0.003')).toThrow();
    expect(() => tonToNano('1e-3')).toThrow();
    expect(() => tonToNano('')).toThrow();
    expect(() => tonToNano('abc')).toThrow();
    expect(() => tonToNano('1.')).toThrow();
    expect(() => tonToNano('.5')).toThrow();
  });

  it('formats nanoTON back to TON strings without losing precision', () => {
    expect(nanoToTon(0n)).toBe('0');
    expect(nanoToTon(3_000_000n)).toBe('0.003');
    expect(nanoToTon(5_000_000n, { suffix: true })).toBe('0.005 TON');
    expect(nanoToTon(1_123_456_789n)).toBe('1.123456789');
    expect(nanoToTon(1_000_000_000_000n)).toBe('1000');
    expect(nanoToTon(-3_000_000n)).toBe('-0.003');
    expect(nanoToTon(1n)).toBe('0.000000001');
  });

  it('parses integer nanoTON strings and bigints', () => {
    expect(parseNanoTon('3000000')).toBe(3_000_000n);
    expect(parseNanoTon('-5000000')).toBe(-5_000_000n);
    expect(parseNanoTon(42n)).toBe(42n);
    expect(() => parseNanoTon('0.003')).toThrow();
  });
});

describe('validateTonAddress', () => {
  it('accepts valid raw TON addresses', () => {
    const raw = '0:' + 'a'.repeat(64);
    const result = validateTonAddress(raw);
    expect(result.valid).toBe(true);
    expect(result.format).toBe('raw');
  });

  it('rejects empty or malformed addresses', () => {
    expect(validateTonAddress('').valid).toBe(false);
    expect(validateTonAddress('not-an-address').valid).toBe(false);
    expect(validateTonAddress('0:1234').valid).toBe(false);
    expect(validateTonAddress('2:' + 'a'.repeat(64)).valid).toBe(false);
  });

  it('rejects 48-char friendly address with bad checksum', () => {
    const bad = 'UQ' + 'A'.repeat(46);
    const result = validateTonAddress(bad);
    expect(result.valid).toBe(false);
  });

  it('accepts a valid CRC16-signed user-friendly TON address', () => {
    // Construct a deterministic valid non-bounceable mainnet address (tag=0x51, wc=0x00, 32-byte hash)
    const bytes = new Uint8Array(36);
    bytes[0] = 0x51;
    bytes[1] = 0x00;
    for (let i = 2; i < 34; i++) bytes[i] = i;

    let crc = 0;
    for (let i = 0; i < 34; i++) {
      crc ^= bytes[i]! << 8;
      for (let b = 0; b < 8; b++) {
        crc = (crc & 0x8000) !== 0 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
      }
    }
    bytes[34] = (crc >> 8) & 0xff;
    bytes[35] = crc & 0xff;

    const friendly = Buffer.from(bytes)
      .toString('base64')
      .replace(/\+/g, '-')
      .replace(/\//g, '_');

    const result = validateTonAddress(friendly);
    expect(result.valid).toBe(true);
    expect(result.format).toBe('friendly');
  });
});
