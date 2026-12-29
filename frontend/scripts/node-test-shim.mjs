// Vitest olmadan, yalnızca Node ≥ 22.6 ile mantık testlerini (src/lib/*.test.ts) çalıştırmak için minimal describe/it/expect.
// Kullanım: npm run test:logic
import { describe, it } from "node:test";
import assert from "node:assert/strict";

function expect(actual, negate = false) {
  const check = (ok, msg) => { if (negate ? ok : !ok) throw new assert.AssertionError({ message: (negate ? "NOT " : "") + msg }); };
  const m = {
    toBe: (e) => check(Object.is(actual, e), `${JSON.stringify(actual)} === ${JSON.stringify(e)}`),
    toEqual: (e) => { let ok = true; try { assert.deepStrictEqual(actual, e); } catch { ok = false; } check(ok, `${JSON.stringify(actual)} eşit ${JSON.stringify(e)}`); },
    toBeNull: () => check(actual === null, `${JSON.stringify(actual)} null`),
    toBeUndefined: () => check(actual === undefined, `${JSON.stringify(actual)} undefined`),
    toBeTruthy: () => check(!!actual, `${JSON.stringify(actual)} truthy`),
    toBeFalsy: () => check(!actual, `${JSON.stringify(actual)} falsy`),
    toContain: (e) => check(actual.includes(e), `${JSON.stringify(actual)} içerir ${JSON.stringify(e)}`),
    toHaveLength: (n) => check(actual.length === n, `uzunluk ${actual.length} === ${n}`),
    toMatch: (re) => check(re.test(actual), `${JSON.stringify(actual)} ~ ${re}`),
    toBeGreaterThan: (n) => check(actual > n, `${actual} > ${n}`),
    toBeLessThan: (n) => check(actual < n, `${actual} < ${n}`),
  };
  if (!negate) m.not = expect(actual, true);
  return m;
}
globalThis.describe = describe; globalThis.it = it; globalThis.expect = (a) => expect(a);
