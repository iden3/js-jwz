import commonJS from '@rollup/plugin-commonjs';
import json from '@rollup/plugin-json';
import { nodeResolve } from '@rollup/plugin-node-resolve';
import typescript from '@rollup/plugin-typescript';
import packageJson from '../package.json' with { type: 'json' };
import tsConfig from '../tsconfig.json' with { type: 'json' };

const compilerOptions = {
  ...tsConfig.compilerOptions,
  outDir: undefined,
  declarationDir: undefined,
  declaration: undefined,
  sourceMap: undefined,
  declarationMap: undefined
};

// Rollup matches a string exactly, so '@iden3/js-crypto' alone would not cover
// '@iden3/js-crypto/bls12381'. Match the package and every subpath.
const external = [
  ...Object.keys(packageJson.peerDependencies)
    .filter((key) => key.startsWith('@iden3/'))
    .map((key) => new RegExp(`^${key}(/|$)`)),
  'snarkjs',
  'ffjavascript'
];

const entries = [
  { input: 'src/index.ts', name: 'index', globalName: 'JWZ' },
  { input: 'src/bls12381/index.ts', name: 'bls12381', globalName: 'JWZBls12381' }
];

const configs = entries.flatMap(({ input, name, globalName }) => {
  const config = {
    input,
    external,
    output: [
      {
        format: 'es',
        file: `dist/browser/esm/${name}.js`,
        sourcemap: true
      }
    ],
    plugins: [
      typescript({
        compilerOptions
      }),
      commonJS(),
      nodeResolve({
        browser: true
      })
    ],
    treeshake: {
      preset: 'smallest'
    }
  };

  return [
    config,
    {
      ...config,
      plugins: [
        json(),
        typescript({
          compilerOptions
        }),
        nodeResolve({
          browser: true
        }),
        commonJS()
      ],
      external: [],
      output: [
        {
          format: 'iife',
          file: `dist/browser/umd/${name}.js`,
          name: globalName,
          sourcemap: true,
          inlineDynamicImports: true
        }
      ]
    }
  ];
});

export default configs;
