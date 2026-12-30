// Type-only: tsc checks that a js-jwz Curve is accepted wherever @iden3/js-merkletree wants its
// own, so Hash.fromString(s, curve) needs no adapter. Run by `npm run test:types`.
import { Hash } from '@iden3/js-merkletree';
import { BN254 } from '../src/curve';

export const h: Hash = Hash.fromString('1', BN254);
