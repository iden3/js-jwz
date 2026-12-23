import { expect, test } from 'vitest';
import { BN254 } from '../src/curve';
import { checkBigIntInField, qString } from '../src/hash';

test('BN254 keeps the exported qString', () => {
  expect(BN254.modulus.toString()).toBe(qString);
  expect(BN254.name).toBe('bn254');
  expect(BN254.snarkName).toBe('bn128');
});

test('field membership follows the curve modulus', () => {
  expect(BN254.inField(0n)).toBe(true);
  expect(BN254.inField(BN254.modulus - 1n)).toBe(true);
  expect(BN254.inField(BN254.modulus)).toBe(false);
  expect(BN254.inField(-1n)).toBe(false);
  expect(BN254.inFieldAll([1n, 2n, BN254.modulus])).toBe(false);
  expect(checkBigIntInField(BN254.modulus - 1n)).toBe(true);
  expect(checkBigIntInField(BN254.modulus)).toBe(false);
});
