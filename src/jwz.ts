import { toBigEndian } from '@iden3/js-iden3-core';
import { base64url as base64 } from 'rfc4648';
import { BN254 } from './curve';
import { hash } from './hash';
import {
  type DynamicProofInputsPreparerHandlerFunc,
  getProvingMethod,
  type ProofInputsPreparerHandlerFunc,
  type ProvingMethod,
  ProvingMethodAlg,
  type ZKProof
} from './proving';

export enum Header {
  Type = 'typ',
  Alg = 'alg',
  CircuitId = 'circuitId',
  Critical = 'crit'
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export interface IRawJSONWebZeroknowledge {
  payload: Uint8Array;
  protectedHeaders: Uint8Array;
  header: { [key: string]: unknown };
  zkp: Uint8Array;

  sanitized(): Promise<Token>;
}

export class RawJSONWebZeroknowledge implements IRawJSONWebZeroknowledge {
  constructor(
    public payload: Uint8Array,
    public protectedHeaders: Uint8Array,
    public header: { [key: string]: unknown },
    public zkp: Uint8Array
  ) {}

  async sanitized(): Promise<Token> {
    if (!this.payload) {
      throw new Error('iden3/js-jwz: missing payload in JWZ message');
    }

    const headers: { [key: string]: unknown } = JSON.parse(decoder.decode(this.protectedHeaders));
    const criticalHeaders = headers[Header.Critical] as string[];
    criticalHeaders.forEach((key: string) => {
      if (!headers[key]) {
        throw new Error(`iden3/js-jwz: header is listed in critical ${key}, but not presented`);
      }
    });

    const alg = headers[Header.Alg] as string;
    const circuitId = headers[Header.CircuitId] as string;

    const method = await getProvingMethod(new ProvingMethodAlg(alg, circuitId));
    const zkp = JSON.parse(decoder.decode(this.zkp));
    const token = new Token(method, decoder.decode(this.payload));
    token.alg = alg;
    token.circuitId = circuitId;
    token.zkProof = zkp;
    for (const [key, value] of Object.entries(headers)) {
      token.setHeader(key, value);
    }

    return token;
  }
}

// Token represents a JWZ Token.
export class Token {
  public alg: string;
  public circuitId: string;
  private raw: IRawJSONWebZeroknowledge;
  public zkProof: ZKProof = {} as ZKProof;

  constructor(
    public readonly method: ProvingMethod,
    payload: string,
    private readonly inputsPreparer?: ProofInputsPreparerHandlerFunc
  ) {
    this.alg = this.method.alg;
    this.circuitId = this.method.circuitId;
    this.raw = {} as IRawJSONWebZeroknowledge;
    this.raw.header = this.getDefaultHeaders();

    this.raw.payload = encoder.encode(payload);
  }

  public setHeader(key: string, value: unknown): void {
    this.raw.header[key] = value;
  }

  public getPayload(): string {
    return decoder.decode(this.raw.payload);
  }

  private getDefaultHeaders(): { [key: string]: string | string[] } {
    return {
      [Header.Alg]: this.alg,
      [Header.Critical]: [Header.CircuitId],
      [Header.CircuitId]: this.circuitId,
      [Header.Type]: 'JWZ'
    };
  }

  // Parse parses a jwz message in compact or full serialization format.
  static parse(tokenStr: string): Promise<Token> {
    // Parse parses a jwz message in compact or full serialization format.
    const token = tokenStr?.trim();
    return token.startsWith('{') ? Token.parseFull(tokenStr) : Token.parseCompact(tokenStr);
  }

  // parseCompact parses a message in compact format.
  private static async parseCompact(tokenStr: string): Promise<Token> {
    const parts = tokenStr.split('.');
    if (parts.length !== 3) {
      throw new Error('iden3/js-jwz: compact JWZ format must have three segments');
    }
    const rawProtected = base64.parse(parts[0], { loose: true });

    const rawPayload = base64.parse(parts[1], { loose: true });

    const proof = base64.parse(parts[2], { loose: true });

    const raw: IRawJSONWebZeroknowledge = new RawJSONWebZeroknowledge(
      rawPayload,
      rawProtected,
      {},
      proof
    );

    return await raw.sanitized();
  }

  // parseFull parses a message in full format.
  private static async parseFull(tokenStr: string): Promise<Token> {
    const raw: IRawJSONWebZeroknowledge = JSON.parse(tokenStr);
    return await raw.sanitized();
  }

  // Prove creates and returns a complete, proved JWZ.
  // The token is proven using the Proving Method specified in the token.
  async prove(provingKey: Uint8Array, wasm: Uint8Array): Promise<string> {
    // all headers must be protected
    const headers = this.serializeHeaders();

    this.raw.protectedHeaders = encoder.encode(headers);

    const msgHash: Uint8Array = await this.getMessageHash();

    if (!this.inputsPreparer) {
      throw new Error('iden3/jwz: prepare func must be defined');
    }
    const inputs: Uint8Array = await this.inputsPreparer(msgHash, this.circuitId);

    const proof: ZKProof = await this.method.prove(inputs, provingKey, wasm);

    const marshaledProof = JSON.stringify(proof);

    this.zkProof = proof;
    this.raw.zkp = encoder.encode(marshaledProof);

    return this.compactSerialize();
  }

  // Prove creates and returns a complete, proved JWZ.
  // The token is proven using the Proving Method specified in the token.
  async dynamicProve(dynamicProvingParams: {
    provingParams: {
      circuitId: string;
      provingKey: Uint8Array;
      wasm: Uint8Array;
    }[];
    inputsPreparerFn: DynamicProofInputsPreparerHandlerFunc | ProofInputsPreparerHandlerFunc;
  }): Promise<string> {
    // all headers must be protected
    const headers = this.serializeHeaders();

    this.raw.protectedHeaders = encoder.encode(headers);

    const msgHash: Uint8Array = await this.getMessageHash();

    if (!dynamicProvingParams.inputsPreparerFn) {
      throw new Error('iden3/jwz: prepare func must be defined');
    }
    const result = await dynamicProvingParams.inputsPreparerFn(msgHash, this.circuitId);

    const targetCircuitId: string =
      'targetCircuitId' in result ? result.targetCircuitId : this.circuitId;
    const provingParams = dynamicProvingParams.provingParams.find(
      (p) => p.circuitId === targetCircuitId
    );

    const inputs: Uint8Array = 'inputs' in result ? result.inputs : result;
    if (!provingParams) {
      throw new Error('iden3/jwz: proving params not found for circuit id');
    }

    if (!this.method.supportedCircuits.includes(targetCircuitId)) {
      throw new Error(
        `iden3/jwz: ${targetCircuitId} is not supported. Valid circuitIds: ${this.method.supportedCircuits.join(
          ', '
        )}`
      );
    }

    const proof: ZKProof = await this.method.prove(
      inputs,
      provingParams.provingKey,
      provingParams.wasm
    );

    proof.proof.protocol = `${proof.proof.protocol};${targetCircuitId}`;

    const marshaledProof = JSON.stringify(proof);

    this.zkProof = proof;
    this.raw.zkp = encoder.encode(marshaledProof);

    return this.compactSerialize();
  }

  // CompactSerialize returns token serialized in three parts: base64 encoded headers, payload and proof.
  compactSerialize(): string {
    if (!this.raw.header || !this.raw.protectedHeaders || !this.zkProof) {
      throw new Error("iden3/jwz:can't serialize without one of components");
    }

    const serializedProtected = base64.stringify(this.raw.protectedHeaders, {
      pad: false
    });
    const serializedProof = base64.stringify(this.raw.zkp, { pad: false });
    const serializedPayload = base64.stringify(this.raw.payload, {
      pad: false
    });
    return `${serializedProtected}.${serializedPayload}.${serializedProof}`;
  }

  // fullSerialize returns marshaled presentation of raw token as json string.
  fullSerialize(): string {
    return JSON.stringify(this.raw);
  }

  async getMessageHash(): Promise<Uint8Array> {
    const serializedHeadersJSON = this.serializeHeaders();

    const serializedHeaders = encoder.encode(serializedHeadersJSON);
    const protectedHeaders = base64.stringify(serializedHeaders, {
      pad: false
    });

    const payload = base64.stringify(this.raw.payload, { pad: false });

    // JWZ ZkProof input value is ASCII(BASE64URL(UTF8(JWS Protected Header)) || '.' || BASE64URL(JWS Payload)).
    const messageToProof = encoder.encode(`${protectedHeaders}.${payload}`);

    const hashInt: bigint = hash(messageToProof, this.method.curve ?? BN254);

    return toBigEndian(hashInt, 32);
  }

  // Verify  perform zero knowledge verification.
  async verify(verificationKey: Uint8Array): Promise<boolean> {
    // 1. prepare hash o payload message that had to be proven
    const msgHash = await this.getMessageHash();

    // 2. verify that zkp is valid

    return this.method.verify(msgHash, this.zkProof, verificationKey);
  }

  async dynamicVerify(dynamicVerificationParams: {
    verificationKeysMap: {
      circuitId: string;
      verificationKey: Uint8Array;
    }[];
  }): Promise<boolean> {
    const msgHash = await this.getMessageHash();
    const targetCircuitId = this.zkProof.proof.protocol.split(';')[1] ?? this.circuitId;

    if (!this.method.supportedCircuits.includes(targetCircuitId)) {
      throw new Error(
        `iden3/jwz: ${targetCircuitId} is not supported. Valid circuitIds: ${this.method.supportedCircuits.join(
          ', '
        )}`
      );
    }

    const verificationKeyMap = dynamicVerificationParams.verificationKeysMap.find(
      (p) => p.circuitId === targetCircuitId
    );
    if (!verificationKeyMap) {
      throw new Error(
        `iden3/jwz: verification key map not found for circuit id ${targetCircuitId}`
      );
    }

    return this.method.verify(msgHash, this.zkProof, verificationKeyMap.verificationKey);
  }

  serializeHeaders() {
    return JSON.stringify(this.raw.header, Object.keys(this.raw.header).sort());
  }
}
