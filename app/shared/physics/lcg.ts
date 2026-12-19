/**
 * MSVC LCG Deterministic Random Number Generator
 * Replicates sub_586B82 / sub_58605B / sub_585B7F
 */

import { LCG_MUL, LCG_ADD } from "./constants";

export class MsvcLcg {
  private state: number;

  constructor(seed: number = 0) {
    this.state = seed >>> 0;
  }

  get seed(): number {
    return this.state;
  }

  /** Step LCG state and return unsigned 15-bit integer (0..0x7FFF) */
  next(): number {
    this.state = (Math.imul(this.state, LCG_MUL) + LCG_ADD) >>> 0;
    return (this.state >>> 16) & 0x7fff;
  }

  /** Step LCG and return floating point [0, 1) */
  nextFloat(): number {
    return this.next() / 0x8000;
  }

  /** Step LCG and return integer in range [0, maxExclusive) */
  nextInt(maxExclusive: number): number {
    if (maxExclusive <= 0) return 0;
    return this.next() % maxExclusive;
  }
}
