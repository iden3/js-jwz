import { poseidon } from '@iden3/js-crypto';
import type { BlsCurvePair } from '@noble/curves/abstract/bls.js';
import { bn254 } from '@noble/curves/bn254.js';

// The bundler copies this class privately into each entry point, so
// `BLS12381 instanceof Curve` is false across the index and bls12381 bundles. Do not write
// `curve === BN254` or a Curve type guard; compare `curve.name`.
//
// This file must never import the BLS12-381 entry: its Poseidon constants table is about
// 1.1 MB and would land in every consumer's bundle. scripts/check-dist.mjs fails the build if it
// does.

export type PoseidonHash = (inputs: bigint[]) => bigint;

/**
 * Curve is the scalar field a JWZ hashes and verifies in. It holds what differs between curves:
 * the field order, the Poseidon permutation over it and the pairing the Groth16 proof is checked
 * with. Every hash and range check is derived from them.
 *
 * A Curve is immutable and nothing about it is global, so both curves run side by side in one
 * process. BN254 is the default everywhere; pass BLS12381 from '@iden3/js-jwz/bls12381' to work
 * in the other field.
 *
 * The `name`, `modulus`, `hash`, `inField` and `inFieldAll` members are the public shape of
 * `Curve` in @iden3/js-merkletree, so a Curve here is accepted there with no adapter.
 */
export class Curve {
  constructor(
    /** 'bn254' or 'bls12381', the spelling the sibling iden3 packages use. */
    readonly name: string,
    /** Order of the scalar field. */
    readonly modulus: bigint,
    readonly hash: PoseidonHash,
    readonly pairing: BlsCurvePair,
    /** The curve name snarkjs writes in `vk.curve` and ffjavascript's getCurveFromName takes. */
    readonly snarkName: string
  ) {}

  /** Reports whether v is a canonical element of the scalar field. */
  inField(v: bigint): boolean {
    return v >= 0n && v < this.modulus;
  }

  /** Reports whether every value is a canonical element of the scalar field. */
  inFieldAll(vs: bigint[]): boolean {
    return vs.every((v) => this.inField(v));
  }
}

/**
 * The scalar field of the BN254 (alt_bn128) curve. It is the default of every function that takes
 * a trailing `curve` argument.
 */
export const BN254 = new Curve(
  'bn254',
  21888242871839275222246405745257275088548364400416034343698204186575808495617n,
  (inputs) => poseidon.hash(inputs),
  bn254,
  'bn128'
);
