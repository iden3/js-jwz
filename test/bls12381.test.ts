import { readFileSync } from 'node:fs';
import { fromBigEndian, toBigEndian } from '@iden3/js-iden3-core';
import { Hash } from '@iden3/js-merkletree';
import { describe, expect, it } from 'vitest';
import {
  AuthV4Groth16Alg,
  AuthV4_8_32Groth16Alg,
  BLS12381,
  provingMethodGroth16AuthV4_8_32Instance,
  provingMethodGroth16AuthV4Instance
} from '../src/bls12381';
import { BN254 } from '../src/curve';
import { hash } from '../src/hash';
import { verifyGroth16Proof } from '../src/index';
import { Header, Token } from '../src/jwz';
import { getProvingMethod, ProvingMethodAlg, registerProvingMethod } from '../src/proving';

const readJSON = (path: string) => JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8'));

// Cross-language vectors produced by go-iden3-crypto (branch feat/bls12381).
const vectors = readJSON('./data/bls12381-hash-vectors.json') as {
  bls12381Order: string;
  bn254Order: string;
  cases: {
    name: string;
    messageHex: string;
    category: string;
    hashBn254: string;
    hashBls12381: string;
  }[];
};

// A genuine snarkjs BLS12-381 Groth16 proof with 3 public signals (userID, challenge, GISTRoot).
const vk = readJSON('./data/authV4/verification_key.json');
const proof = readJSON('./data/authV4/proof.json');
const pubSignals: string[] = readJSON('./data/authV4/public.json');
const alteredPubSignals: string[] = readJSON('./data/authV4/public_altered.json');

describe('BLS12381 curve', () => {
  it('is the BLS12-381 scalar field', () => {
    expect(BLS12381.name).toBe('bls12381');
    expect(BLS12381.snarkName).toBe('bls12381');
    expect(BLS12381.modulus.toString()).toBe(vectors.bls12381Order);
    expect(BN254.modulus.toString()).toBe(vectors.bn254Order);
  });
});

describe('hash over BLS12-381', () => {
  it('covers digests that only the BN254 order reduces', () => {
    const categories = new Set(vectors.cases.map((c) => c.category));
    expect(categories).toContain('below-both-orders');
    expect(categories).toContain('between-bn254-and-bls12381-orders');
    expect(categories).toContain('above-both-orders');
  });

  it.each(vectors.cases.map((c) => [c.name, c] as const))('%s', (_name, c) => {
    const message = Buffer.from(c.messageHex, 'hex');
    expect(hash(message, BLS12381).toString()).toBe(c.hashBls12381);
    // the default stays BN254
    expect(hash(message).toString()).toBe(c.hashBn254);
    expect(hash(message, BN254).toString()).toBe(c.hashBn254);
  });
});

describe('Groth16 verification over BLS12-381', () => {
  const zkp = { proof, pub_signals: pubSignals };

  it('accepts a genuine proof', () => {
    expect(verifyGroth16Proof(zkp, vk, BLS12381)).toBe(true);
  });

  it('rejects altered public signals', () => {
    expect(verifyGroth16Proof({ proof, pub_signals: alteredPubSignals }, vk, BLS12381)).toBe(false);
  });

  it('rejects a signal outside the field', () => {
    const outside = [pubSignals[0], pubSignals[1], BLS12381.modulus.toString()];
    expect(() => verifyGroth16Proof({ proof, pub_signals: outside }, vk, BLS12381)).toThrow(
      /not in the field/
    );
  });

  it('refuses a BLS12-381 key under the default BN254 curve', () => {
    expect(() => verifyGroth16Proof(zkp, vk)).toThrow(/bls12381.*bn128/);
  });

  it('refuses a BN254 key under BLS12-381', () => {
    const bnVk = readJSON('./data/authV2/verification_key.json');
    expect(() => verifyGroth16Proof(zkp, bnVk, BLS12381)).toThrow(/bn128.*bls12381/);
  });
});

describe('authV4 proving method', () => {
  const method = provingMethodGroth16AuthV4Instance;
  const vkBytes = new TextEncoder().encode(JSON.stringify(vk));

  it('is the groth16 authV4 method on BLS12-381', () => {
    expect(method.alg).toBe('groth16');
    expect(method.circuitId).toBe('authV4');
    expect(method.supportedCircuits).toEqual(['authV4', 'authV4-8-32']);
    expect(method.curve.name).toBe('bls12381');
  });

  it('resolves from the registry once registered through the root entry', async () => {
    await registerProvingMethod(AuthV4Groth16Alg, () => method);
    const found = await getProvingMethod(new ProvingMethodAlg('groth16', 'authV4'));
    expect(found).toBe(method);
  });

  it('is not registered as a side effect of importing the bls12381 entry', async () => {
    // The bls entry is deliberately side-effect free: its own bundle has a private copy of
    // proving.ts, so a registration made there would be invisible to Token.parse in the root.
    await expect(
      getProvingMethod(new ProvingMethodAlg('groth16', 'authV4-unregistered'))
    ).rejects.toBe('unknown alg');
  });

  it('verifies a proof against the challenge', async () => {
    const challenge = toBigEndian(BigInt(pubSignals[1]), 32);
    expect(await method.verify(challenge, { proof, pub_signals: pubSignals }, vkBytes)).toBe(true);
  });

  it('rejects a proof for another challenge', async () => {
    const other = toBigEndian(BigInt(pubSignals[1]) + 1n, 32);
    await expect(method.verify(other, { proof, pub_signals: pubSignals }, vkBytes)).rejects.toThrow(
      /challenge is not equal/
    );
  });

  it('reads GISTRoot in the BLS12-381 field', () => {
    const { GISTRoot } = method.unmarshall(pubSignals);
    expect(GISTRoot.bigInt()).toBe(BigInt(pubSignals[2]));
    expect(GISTRoot.string()).toBe(Hash.fromString(pubSignals[2], BLS12381).string());
  });

  it('hashes a token over BLS12-381, and a BN254 token over BN254', async () => {
    const bls = new Token(method, 'payload');
    const bn = new Token(
      (await import('../src/index')).proving.provingMethodGroth16AuthV3Instance,
      'payload'
    );
    const [h1, h2] = await Promise.all([bls.getMessageHash(), bn.getMessageHash()]);
    expect(h1).not.toEqual(h2);

    const serialized = bls.serializeHeaders();
    const message = new TextEncoder().encode(
      `${Buffer.from(serialized).toString('base64url')}.${Buffer.from('payload').toString('base64url')}`
    );
    expect(h1).toEqual(toBigEndian(hash(message, BLS12381), 32));
    expect(JSON.parse(serialized)[Header.CircuitId]).toBe('authV4');
  });
});

// The stand-in circuit constrains nothing about `challenge`, so the inputs preparer can feed it
// the token's real message hash. That makes the whole BLS12-381 path runnable end to end:
// hash in the BLS field -> witness -> groth16.prove -> pairing check -> parse -> verify again.
// It is the only test here that exercises prove(), the witness calculator over a BLS12-381 wasm,
// and terminateCurve's getCurveFromName('bls12381').
describe('authV4 end to end over BLS12-381', () => {
  const zkey = new Uint8Array(readFileSync('./test/data/authV4/circuit_final.zkey'));
  const wasm = new Uint8Array(readFileSync('./test/data/authV4/circuit.wasm'));
  const vkBytes = new Uint8Array(readFileSync('./test/data/authV4/verification_key.json'));
  const circuitInputs = JSON.parse(readFileSync('./test/data/authV4/input.json', 'utf-8'));

  it('proves and verifies a token whose challenge is its own message hash', async () => {
    const preparer = async (messageHash: Uint8Array): Promise<Uint8Array> =>
      new TextEncoder().encode(
        JSON.stringify({
          ...circuitInputs,
          challenge: fromBigEndian(messageHash).toString()
        })
      );

    const token = new Token(provingMethodGroth16AuthV4Instance, 'mymessage', preparer);
    const tokenStr = await token.prove(zkey, wasm);

    // The challenge inside the proof is the hash of the signing input, in the BLS12-381 field.
    expect(BigInt(token.zkProof.pub_signals[1])).toBe(fromBigEndian(await token.getMessageHash()));
    expect(BigInt(token.zkProof.pub_signals[1])).toBeLessThan(BLS12381.modulus);

    expect(await token.verify(vkBytes)).toBe(true);

    await registerProvingMethod(AuthV4Groth16Alg, () => provingMethodGroth16AuthV4Instance);
    const parsed = await Token.parse(tokenStr);
    expect(parsed.circuitId).toBe('authV4');
    expect(parsed.method.curve?.name).toBe('bls12381');
    expect(await parsed.verify(vkBytes)).toBe(true);
  }, 120_000);

  it('rejects the proof under BN254', async () => {
    // Same bytes, wrong field: the vk.curve boundary check must catch it before the pairing.
    expect(() =>
      verifyGroth16Proof({ proof, pub_signals: pubSignals }, vk as never, BN254)
    ).toThrow(/bls12381/);
  });
});

describe('authV4-8-32 proving method', () => {
  it('is its own groth16 method on BLS12-381 and resolves once registered', async () => {
    const method = provingMethodGroth16AuthV4_8_32Instance;
    expect(method.circuitId).toBe('authV4-8-32');
    expect(method.supportedCircuits).toEqual(['authV4-8-32']);
    expect(method.curve.name).toBe('bls12381');
    await registerProvingMethod(AuthV4_8_32Groth16Alg, () => method);
    const found = await getProvingMethod(new ProvingMethodAlg('groth16', 'authV4-8-32'));
    expect(found).toBe(method);
  });
});
