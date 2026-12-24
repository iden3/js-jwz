import { Id } from '@iden3/js-iden3-core';
import { Hash } from '@iden3/js-merkletree';
import { getCurveFromName } from 'ffjavascript';
import {
  AuthV2Circuit,
  AuthV3_8_32Circuit,
  AuthV3Circuit,
  AuthV4Circuit,
  AuthV4_8_32Circuit,
  Groth16,
  prove,
  verify
} from './common';
import { BN254, type Curve } from './curve';
import { type ProvingMethod, ProvingMethodAlg, type ZKProof } from './proving';

// AuthPubSignals auth.circom public signals, the same for every auth circuit version.
export interface AuthPubSignals {
  userID: Id;
  challenge: bigint;
  GISTRoot: Hash;
}
export type AuthV2PubSignals = AuthPubSignals;
export type AuthV3PubSignals = AuthPubSignals;

export const AuthV2Groth16Alg = new ProvingMethodAlg(Groth16, AuthV2Circuit);
export const AuthV3Groth16Alg = new ProvingMethodAlg(Groth16, AuthV3Circuit);
export const AuthV4Groth16Alg = new ProvingMethodAlg(Groth16, AuthV4Circuit);
export const AuthV3_8_32Groth16Alg = new ProvingMethodAlg(Groth16, AuthV3_8_32Circuit);
export const AuthV4_8_32Groth16Alg = new ProvingMethodAlg(Groth16, AuthV4_8_32Circuit);

// ProvingMethodGroth16Auth is the Groth16 proving method for an auth circuit. Each circuit
// version is one configuration of it, not a class of its own.
export class ProvingMethodGroth16Auth implements ProvingMethod {
  constructor(
    public readonly methodAlg: ProvingMethodAlg,
    public readonly curve: Curve = BN254,
    private readonly opts?: { circuitSubVersions: string[] }
  ) {}

  get alg(): string {
    return this.methodAlg.alg;
  }

  get circuitId(): string {
    return this.methodAlg.circuitId;
  }

  get supportedCircuits(): string[] {
    return [...new Set([this.methodAlg.circuitId, ...(this.opts?.circuitSubVersions || [])])];
  }

  async verify(
    messageHash: Uint8Array,
    proof: ZKProof,
    verificationKey: Uint8Array
  ): Promise<boolean> {
    return verify<AuthPubSignals>(
      messageHash,
      proof,
      verificationKey,
      (pubSignals) => this.unmarshall(pubSignals),
      this.curve
    );
  }

  async prove(inputs: Uint8Array, provingKey: Uint8Array, wasm: Uint8Array): Promise<ZKProof> {
    const zkProof = await prove(inputs, provingKey, wasm);
    await this.terminateCurve();
    return zkProof;
  }

  private async terminateCurve(): Promise<void> {
    const snarkCurve = await getCurveFromName(this.curve.snarkName);
    snarkCurve.terminate();
  }

  unmarshall(pubSignals: string[]): AuthPubSignals {
    const len = 3;

    if (pubSignals.length !== len) {
      throw new Error(`invalid number of Output values expected ${len} got ${pubSignals.length}`);
    }

    return {
      userID: Id.fromBigInt(BigInt(pubSignals[0])),
      challenge: BigInt(pubSignals[1]),
      GISTRoot: Hash.fromString(pubSignals[2], this.curve)
    };
  }
}

export const provingMethodGroth16AuthV2Instance: ProvingMethod = new ProvingMethodGroth16Auth(
  AuthV2Groth16Alg
);

export const provingMethodGroth16AuthV3Instance: ProvingMethod = new ProvingMethodGroth16Auth(
  AuthV3Groth16Alg,
  BN254,
  { circuitSubVersions: ['authV3-8-32'] }
);

export const provingMethodGroth16AuthV3_8_32Instance: ProvingMethod = new ProvingMethodGroth16Auth(
  AuthV3_8_32Groth16Alg
);
