/**
 * Safely converts objects containing BigInt values into JSON-serializable objects
 * where BigInts are represented as decimal strings (never lossy floating-point Numbers).
 */
export function serializeJson<T>(data: T): unknown {
  return JSON.parse(
    JSON.stringify(data, (_key, value: unknown) => {
      if (typeof value === 'bigint') {
        return value.toString();
      }
      return value;
    }),
  );
}
