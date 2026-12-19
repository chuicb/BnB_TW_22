/**
 * Character Catalog & Bomber Attributes
 * Parsed from Fx.idd "Attr/BomberAttr" (CBomberAttr loader 0x5C6900 area, 408B RAM stride)
 */

export interface BomberAttr {
  readonly index: number;
  readonly name: string;
  readonly camp: number; // 0=normal, 1=pirate, 2=special
  readonly initSpeed: number;
  readonly maxSpeed: number;
  readonly initBombs: number;
  readonly maxBombs: number;
  readonly initPower: number;
  readonly maxPower: number;
}

export const BOMBER_ATTRIBUTES: ReadonlyArray<BomberAttr> = [
  { index: 0,  name: "Character/C00", camp: 0, initSpeed: 5, maxSpeed: 7, initBombs: 1, maxBombs: 10, initPower: 1, maxPower: 7 }, // 睏寶
  { index: 1,  name: "Character/C01", camp: 0, initSpeed: 4, maxSpeed: 8, initBombs: 2, maxBombs: 7,  initPower: 1, maxPower: 9 }, // 藍寶
  { index: 2,  name: "Character/C03", camp: 0, initSpeed: 5, maxSpeed: 8, initBombs: 1, maxBombs: 8,  initPower: 1, maxPower: 5 }, // 痞子妹
  { index: 3,  name: "Character/C05", camp: 0, initSpeed: 4, maxSpeed: 8, initBombs: 1, maxBombs: 10, initPower: 1, maxPower: 8 }, // 胖寶
  { index: 4,  name: "Character/C04", camp: 0, initSpeed: 4, maxSpeed: 8, initBombs: 2, maxBombs: 9,  initPower: 1, maxPower: 6 }, // 猴子
  { index: 5,  name: "Character/C06", camp: 0, initSpeed: 5, maxSpeed: 9, initBombs: 1, maxBombs: 6,  initPower: 1, maxPower: 7 }, // 囡囡
  { index: 6,  name: "Character/C02", camp: 0, initSpeed: 5, maxSpeed: 8, initBombs: 1, maxBombs: 6,  initPower: 2, maxPower: 7 }, // ㄚ呆
  { index: 7,  name: "Character/C07", camp: 0, initSpeed: 4, maxSpeed: 8, initBombs: 1, maxBombs: 9,  initPower: 2, maxPower: 8 }, // 蛋頭
  { index: 8,  name: "Character/C08", camp: 1, initSpeed: 6, maxSpeed: 9, initBombs: 3, maxBombs: 9,  initPower: 3, maxPower: 7 }, // 海盜船長
  { index: 9,  name: "Character/C09", camp: 1, initSpeed: 5, maxSpeed: 9, initBombs: 3, maxBombs: 9,  initPower: 3, maxPower: 8 }, // 幽靈船長
  { index: 10, name: "Character/C10", camp: 2, initSpeed: 5, maxSpeed: 9, initBombs: 2, maxBombs: 9,  initPower: 1, maxPower: 7 }, // 聖誕老人
];

export function getBomberAttr(charId: number): BomberAttr {
  if (charId >= 0 && charId < BOMBER_ATTRIBUTES.length) {
    return BOMBER_ATTRIBUTES[charId];
  }
  return BOMBER_ATTRIBUTES[0];
}
