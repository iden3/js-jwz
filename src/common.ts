import { fromBigEndian } from '@iden3/js-iden3-core';
import { groth16 } from 'snarkjs';
import { BN254, type Curve } from './curve';
import type { ZKProof } from './proving';
import { witnessBuilder } from './witness_calculator';

export const Groth16 = 'groth16';
export const AuthCircuit = 'auth';
export const AuthV2Circuit = 'authV2';
export const AuthV3Circuit = 'authV3';
export const AuthV4Circuit = 'authV4';
export const AuthV3_8_32Circuit = 'authV3-8-32';
export const AuthV4_8_32Circuit = 'authV4-8-32';
const textDecoder = new TextDecoder();
const ZERO_BIGINT = BigInt(0);

export type Groth16VerificationKey = {
  protocol: 'groth16';
  // Required when you build a key literal, so the curve is always stated. verifyGroth16Proof
  // still tolerates its absence, because a key usually arrives as JSON that nothing has checked.
  curve: 'bn128' | 'bls12381';
  nPublic: number;
  vk_alpha_1: [string, string, string];
  vk_beta_2: [[string, string], [string, string], [string, string]];
  vk_gamma_2: [[string, string], [string, string], [string, string]];
  vk_delta_2: [[string, string], [string, string], [string, string]];
  vk_alphabeta_12: [
    [[string, string], [string, string], [string, string]],
    [[string, string], [string, string], [string, string]]
  ];
  IC: [string, string, string][];
};

export async function prove(
  inputs: Uint8Array,
  provingKey: Uint8Array,
  wasm: Uint8Array
): Promise<ZKProof> {
  const witnessCalculator = await witnessBuilder(wasm as unknown as ArrayBuffer);

  const jsonString = new TextDecoder().decode(inputs);

  const parsedData = JSON.parse(jsonString);
  const wtnsBytes: Uint8Array = await witnessCalculator.calculateWTNSBin(parsedData, 0);

  const { proof, publicSignals } = await groth16.prove(provingKey, wtnsBytes);

  return {
    proof: proof,
    pub_signals: publicSignals
  };
}

const toG1 = ({ pairing }: Curve, [x, y]: string[]) =>
  pairing.G1.Point.fromAffine({ x: BigInt(x), y: BigInt(y) });

const toG2 = ({ pairing }: Curve, [[x0, y0], [x1, y1]]: string[][]) => {
  const Fp2 = pairing.fields.Fp2;
  return pairing.G2.Point.fromAffine({
    x: Fp2.fromBigTuple([BigInt(x0), BigInt(y0)]),
    y: Fp2.fromBigTuple([BigInt(x1), BigInt(y1)])
  });
};

export async function verify<T extends { challenge: bigint }>(
  messageHash: Uint8Array,
  proof: ZKProof,
  verificationKey: Uint8Array,
  unmarshall: (pubSignals: string[]) => T,
  curve: Curve = BN254
): Promise<boolean> {
  const outputs: T = unmarshall(proof.pub_signals);
  const expectedChallenge = fromBigEndian(messageHash);
  if (outputs.challenge !== expectedChallenge) {
    throw new Error('challenge is not equal to message hash');
  }

  const vk: Groth16VerificationKey = JSON.parse(textDecoder.decode(verificationKey));

  return verifyGroth16Proof(proof, vk, curve);
}

export function verifyGroth16Proof(
  zkp: ZKProof,
  vk: Groth16VerificationKey,
  curve: Curve = BN254
): boolean {
  if (!vk.IC) {
    throw new Error(`verification file doesn't exist for circuit`);
  }
  // snarkjs writes the curve into the key. A key for another curve would otherwise fail deep
  // inside the pairing with an opaque error.
  if (vk.curve !== undefined && vk.curve !== curve.snarkName) {
    throw new Error(
      `verification key is for curve ${vk.curve}, but the proving method uses ${curve.snarkName}`
    );
  }
  const { proof, pub_signals } = zkp;
  const { pairing } = curve;
  const G1PP = pairing.G1.Point;

  if (pub_signals.length + 1 !== vk.IC.length) {
    throw new Error(
      `Invalid number of public signals, expected ${vk.IC.length - 1} but got ${pub_signals.length}`
    );
  }

  let cpub = G1PP.ZERO;

  for (let i = 0; i < pub_signals.length; i++) {
    const signal = BigInt(pub_signals[i]);
    // check input inside field
    if (!curve.inField(signal)) {
      throw new Error(`Input value is not in the field ${curve.modulus}`);
    }
    // Skip multiplication by 0 since it contributes nothing to the sum
    if (signal !== ZERO_BIGINT) {
      const [x, y] = vk.IC[i + 1].map(BigInt);
      cpub = cpub.add(G1PP.fromAffine({ x, y }).multiply(signal));
    }
  }
  cpub = cpub.add(toG1(curve, vk.IC[0]));

  const newRes = pairing.pairingBatch([
    { g1: toG1(curve, proof.pi_a).negate(), g2: toG2(curve, proof.pi_b) },
    { g1: cpub, g2: toG2(curve, vk.vk_gamma_2) },
    { g1: toG1(curve, proof.pi_c), g2: toG2(curve, vk.vk_delta_2) },
    { g1: toG1(curve, vk.vk_alpha_1), g2: toG2(curve, vk.vk_beta_2) }
  ]);

  return pairing.fields.Fp12.eql(newRes, pairing.fields.Fp12.ONE);
}
