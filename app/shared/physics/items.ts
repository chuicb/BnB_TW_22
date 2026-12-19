/**
 * Item Catalog & Attributes
 * Parsed from Fx.idd "Attr/ItemAttr" (131 items)
 */

export interface ItemAttr {
  readonly typeId: number;
  readonly name: string;
  readonly iconName: string;
  readonly weight: number;
  readonly fields: ReadonlyArray<number>;
}

export enum CoreItemId {
  Bomb = 0,
  Fire = 1,
  Roller = 2,
  Shoe = 3,
  Punch = 4,
  MaxPower = 5,
  Hollow = 6,
  Skeleton0 = 7,
  Skeleton1 = 8,
  MoonWalk = 9,
  SuperMan = 10,
  GreenDevil = 11,
  Needle = 86,
  Scanner = 87,
  Potion = 88,
  Shield = 91,
  CoupleNeedle = 94,
  Drill = 118,
}

export function isItemActive(fields: ReadonlyArray<number>): boolean {
  return fields[1] > 0;
}

export function getItemUseAction(fields: ReadonlyArray<number>): number {
  return fields[2];
}
