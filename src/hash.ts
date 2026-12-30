import { fromBigEndian } from '@iden3/js-iden3-core';
import { sha256 } from '@noble/hashes/sha2.js';
import { BN254, type Curve } from './curve';

// Q is the order of the integer field (Zq) that fits inside the SNARK, for BN254.
export const qString = BN254.modulus.toString();

export function hash(message: Uint8Array, curve: Curve = BN254): bigint {
  // 1. sha256 hash
  const hashBytes = sha256(message);

  // 2. swap hash before hashing
  const bi = fromBigEndian(hashBytes.reverse());

  const m = checkBigIntInField(bi, curve) ? bi : bi % curve.modulus;

  return curve.hash([m]);
}

// checkBigIntInField checks if given bigint fits in a Field Q element of the curve
export function checkBigIntInField(a: bigint, curve: Curve = BN254): boolean {
  return a < curve.modulus;
}
