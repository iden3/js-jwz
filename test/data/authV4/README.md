# authV4 BLS12-381 fixtures

**The real authV4 circuit does not exist yet.** `iden3/circuits@feat/bls12381` has authV3 and
authV3-8-32 only. `authV4_standin.circom` is a stand-in with the same public-signal shape as
authV3 (three public inputs: `userID`, `challenge`, `GISTRoot`) and arbitrary semantics. Replace
every file here once the real circuit lands.

What these fixtures are good for: they are a genuine BLS12-381 Groth16 proof, so they exercise
this library's own pairing check, witness calculation and proving over the BLS12-381 curve. They
say nothing about authV4's semantics.

| file | what it is |
| --- | --- |
| `authV4_standin.circom` | the stand-in circuit source |
| `circuit.wasm`, `circuit_final.zkey` | circom 2.2.3 `-p bls12381`, then snarkjs groth16 setup |
| `verification_key.json` | snarkjs `zkey export verificationkey`; carries `"curve": "bls12381"` |
| `proof.json`, `public.json` | snarkjs `groth16 prove` over `input.json` |
| `public_altered.json` | `public.json` with `GISTRoot + 1`, the negative fixture |
| `input.json` | witness inputs; `userID` and `GISTRoot` are taken from the authV3 test inputs |

Trusted setup: the BLS12-381 powers-of-tau `pot28_bls12381_0008_prepared_18.ptau` from
`iden3/circuits`, plus one local contribution. **Test-only. Never use this zkey in production.**

Verified with `snarkjs groth16 verify`: `public.json` passes, `public_altered.json` fails.
