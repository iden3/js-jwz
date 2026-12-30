// Checks the built package the way a consumer loads it. Run after `npm run build`
// (it is not part of `npm test`, which must stay build-free).
//
// The package imports itself by name, so the `exports` map picks the files, the same as for an
// installed copy: "node" + "import" gives dist/node/esm, "node" + "require" gives dist/node/cjs.
// For each build it hashes the cross-language vectors on both curves through both entry points,
// verifies a genuine BLS12-381 Groth16 proof, and checks that importing the bls12381 entry
// registers authV4 in the root entry's registry by hand. It exits non-zero on a mismatch. It then checks
// that the BLS12-381 Poseidon constants stayed out of the root bundles.
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { exit, stderr, stdout } from 'node:process';
import { fileURLToPath } from 'node:url';

const readJSON = async (path) => JSON.parse(await readFile(new URL(path, import.meta.url), 'utf8'));
const vectors = await readJSON('../test/data/bls12381-hash-vectors.json');
const vk = await readJSON('../test/data/authV4/verification_key.json');
const proof = await readJSON('../test/data/authV4/proof.json');
const pubSignals = await readJSON('../test/data/authV4/public.json');
const alteredPubSignals = await readJSON('../test/data/authV4/public_altered.json');

const failures = [];

const checkBuild = async (label, files, root, bls) => {
  stdout.write(`${label}: ${files.join(', ')}\n`);
  const curves = { bls12381: bls.BLS12381 };
  if (bls.BLS12381?.name !== 'bls12381') {
    failures.push(`${label}: expected curve bls12381, got ${bls.BLS12381?.name}`);
    return;
  }

  for (const c of vectors.cases) {
    const message = Buffer.from(c.messageHex, 'hex');
    const gotBn = root.hash(message).toString();
    const gotBls = root.hash(message, curves.bls12381).toString();
    if (gotBn !== c.hashBn254) {
      failures.push(`${label} ${c.name} bn254: got ${gotBn}, want ${c.hashBn254}`);
    }
    if (gotBls !== c.hashBls12381) {
      failures.push(`${label} ${c.name} bls12381: got ${gotBls}, want ${c.hashBls12381}`);
    }
  }
  stdout.write(`${label}: ${vectors.cases.length} hash vectors checked on both curves\n`);

  const good = root.verifyGroth16Proof({ proof, pub_signals: pubSignals }, vk, curves.bls12381);
  const bad = root.verifyGroth16Proof(
    { proof, pub_signals: alteredPubSignals },
    vk,
    curves.bls12381
  );
  if (good !== true) failures.push(`${label}: genuine BLS12-381 proof was rejected`);
  if (bad !== false) failures.push(`${label}: altered BLS12-381 proof was accepted`);
  try {
    root.verifyGroth16Proof({ proof, pub_signals: pubSignals }, vk);
    failures.push(`${label}: a BLS12-381 key was accepted under the default BN254 curve`);
  } catch {
    // expected: the boundary check refuses a key for another curve
  }

  // The bls entry has no side effects, so authV4 must be registered through the root entry's own
  // registerProvingMethod: that is the registry Token.parse reads. Registering through the bls
  // bundle's private copy of proving.ts would not be visible here, which is the point of the check.
  await root.proving.registerProvingMethod(
    bls.AuthV4Groth16Alg,
    () => bls.provingMethodGroth16AuthV4Instance
  );
  const method = await root.proving.getProvingMethod(
    new root.ProvingMethodAlg('groth16', 'authV4')
  );
  if (method.curve?.name !== 'bls12381') {
    failures.push(`${label}: groth16:authV4 resolved with curve ${method.curve?.name}`);
  }
  for (const circuitId of ['authV2', 'authV3', 'authV3-8-32']) {
    const m = await root.proving.getProvingMethod(new root.ProvingMethodAlg('groth16', circuitId));
    if (m.curve?.name !== 'bn254') {
      failures.push(`${label}: groth16:${circuitId} resolved with curve ${m.curve?.name}`);
    }
  }
  stdout.write(`${label}: proof verified, authV4 registered via root, authV2/V3 on bn254\n`);
};

const require = createRequire(import.meta.url);
const ENTRIES = ['@iden3/js-jwz', '@iden3/js-jwz/bls12381'];
const rel = (path) => path.slice(path.indexOf('dist/'));

const esmBls = await import(ENTRIES[1]);
await checkBuild(
  'esm',
  ENTRIES.map((id) => rel(fileURLToPath(import.meta.resolve(id)))),
  await import(ENTRIES[0]),
  esmBls
);
const cjsBls = require(ENTRIES[1]);
await checkBuild(
  'cjs',
  ENTRIES.map((id) => rel(require.resolve(id))),
  require(ENTRIES[0]),
  cjsBls
);

// The BLS12-381 Poseidon constants table is about 1.1 MB and must never reach a root-entry
// bundle. No test would notice if it did: everything would still hash correctly, just 1.1 MB
// heavier for consumers that only use BN254.
//
// Two ways in, so two checks. The esm and cjs bundles keep @iden3/js-crypto external, so a leak
// shows up as an import of its bls12381 subpath. The umd bundles inline their dependencies, so a
// leak shows up as the table itself.
//
// BLS_MARKER is one Poseidon round constant of that table, absent from the BN254 tables.
// dist/browser/umd/bls12381.js bundles js-crypto in, so it is the positive control: if the
// marker ever stops matching the table, that assertion fails instead of this check passing on a
// string nothing holds.
const BLS_MARKER = '19257038036680949359750312669786877991949435402254120286184196891950884077233';
const BLS_SUBPATH = '@iden3/js-crypto/bls12381';
const CONTROL_BUNDLE = 'dist/browser/umd/bls12381.js';
const ROOT_BUNDLES = [
  'dist/node/esm/index.js',
  'dist/node/cjs/index.cjs',
  'dist/browser/esm/index.js',
  'dist/browser/umd/index.js'
];
const BLS_BUNDLES = [
  'dist/node/esm/bls12381.js',
  'dist/node/cjs/bls12381.cjs',
  'dist/browser/esm/bls12381.js'
];

const checkBundles = async () => {
  const before = failures.length;
  const control = await readFile(CONTROL_BUNDLE, 'utf8');
  if (!control.includes(BLS_MARKER)) {
    failures.push(
      `bundles: BLS_MARKER is missing from ${CONTROL_BUNDLE}, so it no longer identifies the constants table`
    );
  }

  for (const file of ROOT_BUNDLES) {
    const source = await readFile(file, 'utf8');
    if (source.includes(BLS_MARKER)) {
      failures.push(`bundles: ${file} contains the BLS12-381 Poseidon constants`);
    }
    if (source.includes(BLS_SUBPATH)) {
      failures.push(`bundles: ${file} imports ${BLS_SUBPATH}`);
    }
  }
  for (const file of BLS_BUNDLES) {
    const source = await readFile(file, 'utf8');
    if (!source.includes(BLS_SUBPATH)) {
      failures.push(`bundles: ${file} should import ${BLS_SUBPATH}`);
    }
  }
  if (failures.length === before) {
    stdout.write(
      `bundles: ${ROOT_BUNDLES.length} root bundles free of BLS12-381 constants, ${BLS_BUNDLES.length} bls12381 bundles import them, ${CONTROL_BUNDLE} holds them\n`
    );
  }
};

await checkBundles();

if (failures.length > 0) {
  stderr.write(`${failures.join('\n')}\n`);
  exit(1);
}
stdout.write('dist ok\n');
