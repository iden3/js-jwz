// BLS12-381 entry point (@iden3/js-jwz/bls12381). Kept out of src/index.ts on purpose: the
// BLS12-381 Poseidon constants table is about 1.1 MB and must not reach consumers that only use
// BN254. scripts/check-dist.mjs fails the build if it ever does.
//
// This module has no side effects. The root entry registers its own proving methods on import,
// but this one cannot: the two entry points are separate bundles with a private copy of
// proving.ts each, so a registration made here would land in a registry that the root's
// Token.parse never reads. Register authV4 yourself, with the root entry's own function, which
// is the registry Token.parse consults:
//
//   import { proving } from '@iden3/js-jwz';
//   import {
//     AuthV4Groth16Alg,
//     AuthV4_8_32Groth16Alg,
//     provingMethodGroth16AuthV4Instance,
//     provingMethodGroth16AuthV4_8_32Instance
//   } from '@iden3/js-jwz/bls12381';
//
//   proving.registerProvingMethod(AuthV4Groth16Alg, () => provingMethodGroth16AuthV4Instance);
//   proving.registerProvingMethod(AuthV4_8_32Groth16Alg, () => provingMethodGroth16AuthV4_8_32Instance);
//
// hash() and verifyGroth16Proof() need no registration. Pass them BLS12381 directly.
import { poseidon, Q } from '@iden3/js-crypto/bls12381';
import { bls12_381 } from '@noble/curves/bls12-381.js';
import {
  AuthV4Groth16Alg,
  AuthV4_8_32Groth16Alg,
  ProvingMethodGroth16Auth
} from '../authGroth16';
import { Curve } from '../curve';

/**
 * The scalar field of the BLS12-381 curve, with the Poseidon permutation the iden3 circuits use
 * over it. Pass it as the trailing `curve` argument of `hash` and `verifyGroth16Proof`.
 */
export const BLS12381 = new Curve(
  'bls12381',
  Q,
  (inputs) => poseidon.hash(inputs),
  bls12_381,
  'bls12381'
);

/** Groth16 proving method for the authV4 circuit, the BLS12-381 auth circuit. */
export const provingMethodGroth16AuthV4Instance = new ProvingMethodGroth16Auth(
  AuthV4Groth16Alg,
  BLS12381,
  { circuitSubVersions: ['authV4-8-32'] }
);

/** Groth16 proving method for the authV4-8-32 circuit, registered under its own header circuitId. */
export const provingMethodGroth16AuthV4_8_32Instance = new ProvingMethodGroth16Auth(
  AuthV4_8_32Groth16Alg,
  BLS12381
);

export { AuthV4Circuit, AuthV4_8_32Circuit } from '../common';
export { AuthV4Groth16Alg, AuthV4_8_32Groth16Alg, ProvingMethodGroth16Auth };
