# js-jwz

JS implementation of JSON Web Zero-knowledge standard.

<h2> WARNING </h2>

All code here is experimental and WIP

## BLS12-381

`hash` and `verifyGroth16Proof` work over the BN254 scalar field by default. The `authV2`, `authV3` and `authV3-8-32` circuits stay on BN254. `authV4` is the BLS12-381 auth circuit, in the `bls12381` entry point:

```ts
import { hash, proving, Token, verifyGroth16Proof } from '@iden3/js-jwz';
import {
  AuthV4Groth16Alg,
  BLS12381,
  provingMethodGroth16AuthV4Instance
} from '@iden3/js-jwz/bls12381';

// hash a message in the BLS12-381 scalar field
const h = hash(message, BLS12381);

// verify a BLS12-381 Groth16 proof (the verification key must be a BLS12-381 key)
verifyGroth16Proof(zkp, verificationKey, BLS12381);

// build a token that proves with authV4
const token = new Token(provingMethodGroth16AuthV4Instance, payload, inputsPreparer);

// to let Token.parse resolve an authV4 token, register the method once at start-up,
// with the root entry's registerProvingMethod
proving.registerProvingMethod(AuthV4Groth16Alg, () => provingMethodGroth16AuthV4Instance);
```

The curve is a value, not global state, so both curves run side by side in one process. A token hashes its signing input in the field of its proving method, so `Token.getMessageHash`, `prove` and `verify` need no extra argument. Existing code that omits the `curve` argument keeps hashing over BN254, and BN254 tokens keep `alg: "groth16"` and their circuit ids.

`verifyGroth16Proof` throws when the verification key names a curve other than the one you pass. A BLS12-381 key under the default curve fails with that message, not with an error from inside the pairing.

`BLS12381` is accepted wherever `@iden3/js-merkletree` takes a `Curve`, for example `Hash.fromString(s, BLS12381)`.

`@iden3/js-jwz/bls12381` is a separate entry point because the BLS12-381 Poseidon constants table is about 1.1 MB. A program that only uses BN254 never links it.

The entry point has no side effects, so unlike the root entry it does not register its proving method on import. The two entry points are separate bundles with a private copy of the registry each, so a registration made inside the `bls12381` bundle would be invisible to `Token.parse` in the root. Call `proving.registerProvingMethod` from the root entry, as above, and only `hash` and `verifyGroth16Proof` need nothing at all.
