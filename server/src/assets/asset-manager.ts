import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { TW_CONSTANTS, type ServerConfig } from "../config.ts";
import { crc32BnB } from "../crypto/crc.ts";
import {
  buildChannel2SmartStream,
  buildFxStockSmartStream,
  buildMultiSvrSmartStream,
  buildPackageMapSmartStream,
  buildStringTableSmartStream,
  parseSsdFile,
  parseStringTableSmartStream,
  SmartStreamReader,
  SmartStreamWriter,
  type Channel2ConfigEntry,
  type FxStockShopItem,
} from "../crypto/smart-stream.ts";
import { PackArchive } from "./pack-loader.ts";

export interface BomberCharacterAttr {
  id: number;
  internalName: string;
  specialType: number;
  bmbMin: number;
  bmbMax: number;
  pwrMin: number;
  pwrMax: number;
  spdMin: number;
  spdMax: number;
}

export interface MountAttr {
  mountId: number;
  name: string;
  stats: number[];
}

export interface FieldItemAttr {
  index: number;
  spritePath: string;
  displayName: string;
  dropWeight: number;
  useCount: number;
  category: number;
  effectCode: number;
  durationMs: number;
  isPassiveOnPickup: boolean;
}

export interface TileInfoAttr {
  index: number;
  name: string;
  /** 0 = Ground, 1 = Hard Indestructible Wall, 2 = Soft Destructible Block, 3 = Passable Bush */
  tileType: number;
  /** Non-zero for movable boxes such as Tile00_Box/BoxGray */
  pushable: boolean;
}

export interface MapMonsterSpawn {
  monsterType: string;
  x: number;
  y: number;
  aiType: number;
  hp: number;
  dir: number;
}

export interface GameMapData {
  /** Exact 0-based index in CGameMapInfoList (sub_4E7DCE) */
  mapId: number;
  /** Filename after "Map/", e.g. "Village00" */
  fileName: string;
  /** Prefix stem without extension, e.g. "Village00" */
  stem: string;
  version: number;
  maxPlayers: number;
  modeMask: number;
  width: number;
  height: number;
  spawns: Array<Array<{ x: number; y: number }>>;
  floorGrid: Uint32Array;
  blockGrid: Uint32Array;
  dropRatePercent: number;
  maxDropCaps: Map<number, number>;
  dropWeightsByCode: Map<string, number>;
  fixedDrops: Array<{ x: number; y: number; itemCode: string; prob: number; itemTypeId: number }>;
  patrolPaths: Array<Array<{ x: number; y: number }>>;
  monsterSpawns: MapMonsterSpawn[];
}

export interface SsdCacheEntry {
  container: Uint8Array;
  c2sHash: number;
}

/**
 * Loads and caches all authoritative game data from Taiwan BnB v22 client files:
 *  - Fx.idx / Fx.idd (BomberAttr, ItemAttr, MapGroup, all 319 Map/*.i16)
 *  - CharTE.idx & EmoTE.idx (validates avatar & emotion asset codes)
 *  - csysstr.ssd, filterstr.ssd, esfn.ssd + dynamic multisvr.ssd, fxdynimginfo.ssd, fxdynmapinfo.ssd, channel2
 */
export class AssetManager {
  public readonly bombers: BomberCharacterAttr[] = [];
  public readonly mounts: MountAttr[] = [];
  public readonly fieldItems: FieldItemAttr[] = [];
  public readonly tileInfos: TileInfoAttr[] = [];
  private readonly tileInfoIndexByName = new Map<string, number>();
  public readonly objectTableNames: string[] = [];
  public readonly mapGroups = new Map<string, string[]>();
  public readonly maps: GameMapData[] = [];
  public readonly mapsByStem = new Map<string, GameMapData>();
  public readonly validAvatarAssets = new Set<string>();
  public readonly validEmotionAssets = new Set<string>();
  public stringTable = new Map<number, string>();
  public fxStockItems: FxStockShopItem[] = [];

  public csysstrSsd!: SsdCacheEntry;
  public filterstrSsd!: SsdCacheEntry;
  public esfnSsd!: SsdCacheEntry;
  public fxdynimginfoSsd!: SsdCacheEntry;
  public fxdynmapinfoSsd!: SsdCacheEntry;
  public multisvrSsd!: SsdCacheEntry;
  public channel2Ssd!: SsdCacheEntry;
  public stringtableIni!: SsdCacheEntry;
  public fxstockIni!: SsdCacheEntry;
  public packagemapIni!: SsdCacheEntry;

  constructor(private readonly config: ServerConfig) {}

  loadAll(channels: Channel2ConfigEntry[]): void {
    const root = this.config.clientRootDir;
    const fxIdx = join(root, "Fx.idx");
    const fxIdd = join(root, "Fx.idd");

    if (existsSync(fxIdx) && existsSync(fxIdd)) {
      const fx = new PackArchive(fxIdx, fxIdd, TW_CONSTANTS.PACK_SEED_FX, true);
      this.parseBomberAttr(fx.extract("Attr/BomberAttr.i16"));
      this.parseItemAttr(fx.extract("Attr/ItemAttr.i16"));
      this.parseMapGroup(fx.extract("Attr/MapGroup.i16"));
      const tileInfoEntry = fx.entries.find((e) => e.normalizedPath === "tileinfo/tileinfolist");
      if (tileInfoEntry) {
        this.parseTileInfoList(fx.extract(tileInfoEntry));
      }
      const objectTableEntry = fx.entries.find((e) => e.normalizedPath === "objecttable/objecttable");
      if (objectTableEntry) {
        this.parseObjectTable(fx.extract(objectTableEntry));
      }

      // Exact CGameMapInfoList (0x004E8597) iteration order over Fx.idx!
      // Note: In Pack v1.5 .idx, entry relPath omits ".i16" (e.g. "Map/Village00").
      for (const entry of fx.entries) {
        if (entry.normalizedPath.startsWith("map/")) {
          const mapBytes = fx.extract(entry);
          const fileName = entry.relPath.slice(4); // strip "Map\" or "Map/"
          const stem = fileName.replace(/\.i16$/i, "");
          const mapData = this.parseMapFile(this.maps.length, fileName, stem, mapBytes);
          this.maps.push(mapData);
          this.mapsByStem.set(stem.toLowerCase(), mapData);
          this.mapsByStem.set(stem.toLowerCase().replace(/_/g, ""), mapData);
        }
      }
    }

    const charIdx = join(root, "CharTE.idx");
    const charIdd = join(root, "CharTE.idd");
    if (existsSync(charIdx) && existsSync(charIdd)) {
      const charPack = new PackArchive(charIdx, charIdd, TW_CONSTANTS.PACK_SEED_CHAR_EMO, false);
      for (const e of charPack.entries) {
        this.validAvatarAssets.add(e.normalizedPath);
      }
    }

    const emoIdx = join(root, "EmoTE.idx");
    const emoIdd = join(root, "EmoTE.idd");
    if (existsSync(emoIdx) && existsSync(emoIdd)) {
      const emoPack = new PackArchive(emoIdx, emoIdd, TW_CONSTANTS.PACK_SEED_CHAR_EMO, false);
      for (const e of emoPack.entries) {
        this.validEmotionAssets.add(e.normalizedPath);
      }
    }

    this.loadOrBuildSsdCaches(root, channels);
  }

  private parseBomberAttr(buf: Uint8Array): void {
    const r = new SmartStreamReader(buf);
    let idx = 0;
    while (r.remaining > 0) {
      const internalName = r.readStrLE();
      const specialType = r.readI32LE();
      const spdMin = r.readI32LE();
      const spdMax = r.readI32LE();
      const bmbMin = r.readI32LE();
      const bmbMax = r.readI32LE();
      const pwrMin = r.readI32LE();
      const pwrMax = r.readI32LE();
      r.readI32LE(); // u7
      r.readI32LE(); // u8
      r.readI32LE(); // u9
      this.bombers.push({
        id: idx++,
        internalName,
        specialType,
        bmbMin,
        bmbMax,
        pwrMin,
        pwrMax,
        spdMin,
        spdMax,
      });
    }
  }

  private parseItemAttr(buf: Uint8Array): void {
    const r = new SmartStreamReader(buf);
    r.readI32LE(); // base_speed_unit = 60
    r.readI32LE(); // reserved = 0
    const mountCount = r.readU32LE();
    for (let i = 0; i < mountCount; i++) {
      const mountId = r.readU32LE();
      const name = r.readStrLE();
      const stats: number[] = [];
      for (let s = 0; s < 8; s++) stats.push(r.readI32LE());
      this.mounts.push({ mountId, name, stats });
    }
    let idx = 0;
    while (r.remaining > 0) {
      const spritePath = r.readStrLE();
      const displayName = r.readStrLE();
      const p: number[] = [];
      for (let k = 0; k < 8; k++) p.push(r.readI32LE());
      this.fieldItems.push({
        index: idx++,
        spritePath,
        displayName,
        dropWeight: p[0] ?? 0,
        useCount: p[1] ?? 1,
        category: p[2] ?? 0,
        effectCode: p[3] ?? 0,
        durationMs: p[4] ?? 0,
        isPassiveOnPickup: (p[7] ?? 0) !== 0,
      });
    }
  }

  private parseMapGroup(buf: Uint8Array): void {
    const r = new SmartStreamReader(buf);
    const groupCnt = r.readU32LE();
    for (let g = 0; g < groupCnt; g++) {
      const key = r.readStrLE();
      const mapCnt = r.readU32LE();
      const list: string[] = [];
      for (let m = 0; m < mapCnt; m++) {
        list.push(r.readStrLE());
      }
      this.mapGroups.set(key, list);
    }
  }

  private parseTileInfoList(buf: Uint8Array): void {
    const xml = new SmartStreamReader(buf).readStrLE();
    let idx = 0;
    for (const m of xml.matchAll(/<Tile\s+Name="([^"]+)"\s+Data="([0-9a-fA-F]+)"/g)) {
      const name = m[1]!;
      const hex = m[2]!;
      const readWord = (wordIdx: number): number => {
        const o = wordIdx * 8;
        if (o + 8 > hex.length) return 0;
        const b0 = parseInt(hex.slice(o, o + 2), 16);
        const b1 = parseInt(hex.slice(o + 2, o + 4), 16);
        const b2 = parseInt(hex.slice(o + 4, o + 6), 16);
        const b3 = parseInt(hex.slice(o + 6, o + 8), 16);
        return (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0;
      };
      const tileType = readWord(0);
      const pushFlag = readWord(2);
      const curIdx = idx++;
      this.tileInfoIndexByName.set(name.toLowerCase(), curIdx);
      this.tileInfos.push({
        index: curIdx,
        name,
        tileType,
        pushable: tileType === 2 && pushFlag !== 0,
      });
    }
  }

  /**
   * Parses `ObjectTable/ObjectTable` (`dword_929BF4`, `sub_460111` / `0x004E5845`):
   * `[u32LE entryCnt(1187), entryCnt × [strLE objectName, u32LE dataOffset]]`.
   * Map `floorGrid` / `blockGrid` values index directly into `objectTableNames` (e.g.
   * `883 = Tile12_Ground/LapTile01_Vert`, `884 = LapTile02_Horz`, `886 = LapTile03_Horz`, `888 = LapTile04_Horz`).
   */
  private parseObjectTable(buf: Uint8Array): void {
    const r = new SmartStreamReader(buf);
    if (r.remaining < 4) return;
    const cnt = r.readU32LE();
    for (let i = 0; i < cnt && r.remaining >= 4; i++) {
      this.objectTableNames.push(r.readStrLE());
      if (r.remaining >= 4) r.readU32LE();
    }
  }

  public getObjectTileName(objectTableIdx: number): string {
    return this.objectTableNames[objectTableIdx] ?? this.tileInfos[objectTableIdx]?.name ?? "";
  }

  /**
   * Translates a raw `.map` `ObjectTable` ID (`0..1186`) into its authoritative `TileInfoList`
   * index (`0..898`) via `CMapObjToTileInfo` (`0x004E5845`), so `Village00` `241=HouseBlue`,
   * `244=Tree00`, `220=BoxOrange`, etc. resolve to exact `HardWall` / `SoftBox` / `Bush` physics.
   */
  public resolveObjectBlockTileIndex(rawObjectTableId: number): number {
    if (rawObjectTableId === 0xffffffff) return 0xffffffff;
    const objName = this.objectTableNames[rawObjectTableId];
    if (objName) {
      const mapped = this.tileInfoIndexByName.get(objName.toLowerCase());
      if (mapped !== undefined) return mapped;
    }
    return rawObjectTableId;
  }

  /**
   * Resolves a `.map` `fixedDrops` `itemCode` to its `ItemAttr.i16` `fieldItems` index,
   * including TW v22 alias paths (`Item/Kart` -> `Item/ItemKart`, `Item/Kart0` -> `Item/ItemKart0`,
   * `Item/Nitro` -> `Nitro`, `Item/Treasure*` -> `Treasure*`).
   */
  public resolveFieldItemIndex(itemCode: string): number {
    const lower = itemCode.toLowerCase();
    let idx = this.fieldItems.findIndex((fi) => fi.spritePath.toLowerCase() === lower);
    if (idx >= 0) return idx;
    if (lower.startsWith("item/")) {
      const bare = lower.slice(5);
      idx = this.fieldItems.findIndex((fi) => fi.spritePath.toLowerCase() === bare);
      if (idx >= 0) return idx;
      const itemPrefixed = `item/item${bare}`;
      idx = this.fieldItems.findIndex((fi) => fi.spritePath.toLowerCase() === itemPrefixed);
      if (idx >= 0) return idx;
    }
    return 0;
  }

  public getTileCollisionType(
    blockVal: number,
  ): { kind: "empty" | "hard" | "soft" | "bush"; pushable: boolean } {
    if (blockVal === 0xffffffff) {
      return { kind: "empty", pushable: false };
    }
    const info = this.tileInfos[blockVal];
    if (!info) {
      // Synthetic fallback when Fx.idd is absent (0 treated as empty, <1000 soft, >=1000 hard)
      if (this.tileInfos.length === 0) {
        if (blockVal === 0) return { kind: "empty", pushable: false };
        return (blockVal & 0xffff) < 1000
          ? { kind: "soft", pushable: false }
          : { kind: "hard", pushable: false };
      }
      return { kind: "empty", pushable: false };
    }
    switch (info.tileType) {
      case 0:
        return { kind: "empty", pushable: false };
      case 1:
        return { kind: "hard", pushable: false };
      case 2:
        return { kind: "soft", pushable: info.pushable };
      case 3:
        return { kind: "bush", pushable: false };
      default:
        return { kind: "hard", pushable: false };
    }
  }

  /**
   * Exact Map/* binary layout verified against CGameMapInfoList::sub_4E8597 (0x004E8597):
   *  - If w0 >= 1000: [ver, maxPlayers, modeMask, width, height]
   *    Else:          [width, height] (ver=1000, maxPlayers=8, modeMask=1)
   *  - [spawnSlotCnt, 7×i32, optCnt, 4×i32, hasLayers]
   *  - spawnSlotCnt × [i32 x, i32 y]
   *  - u32 extraSpawnCnt, extraSpawnCnt × [4 × i32]
   *  - (width * height) × [u32 floorTile, u32 blockTile]
   *  - Trailing metadata: dropWeights, dropRatePercent, fixedDrops, patrolPaths, monsterSpawns
   */
  private parseMapFile(mapId: number, fileName: string, stem: string, buf: Uint8Array): GameMapData {
    const r = new SmartStreamReader(buf);
    const firstWord = r.readI32LE();
    let version = 1000;
    let maxPlayers = 8;
    let modeMask = 1;
    let width: number;
    let height: number;

    if (firstWord >= 1000) {
      version = firstWord;
      maxPlayers = r.readI32LE();
      modeMask = r.readI32LE();
      width = r.readI32LE();
      height = r.readI32LE();
    } else {
      width = firstWord;
      height = r.readI32LE();
    }

    const spawnSlotCnt = r.readI32LE();
    for (let i = 0; i < 7; i++) r.readI32LE();
    r.readI32LE(); // v14
    for (let i = 0; i < 4; i++) r.readI32LE();
    /* hasExtraMeta */ r.readI32LE();

    const spawns: Array<Array<{ x: number; y: number }>> = [];
    const cellCount = Math.max(0, width * height);
    const floorGrid = new Uint32Array(cellCount);
    const blockGrid = new Uint32Array(cellCount);
    let dropRatePercent = 60;
    const maxDropCaps = new Map<number, number>();
    const dropWeightsByCode = new Map<string, number>();
    const fixedDrops: Array<{ x: number; y: number; itemCode: string; prob: number; itemTypeId: number }> = [];
    const patrolPaths: Array<Array<{ x: number; y: number }>> = [];
    const monsterSpawns: MapMonsterSpawn[] = [];

    const basePts: Array<{ x: number; y: number }> = [];
    for (let s = 0; s < spawnSlotCnt; s++) {
      basePts.push({ x: r.readI32LE(), y: r.readI32LE() });
    }
    spawns.push(basePts);

    const extraCnt = r.readU32LE();
    for (let e = 0; e < extraCnt; e++) {
      r.readI32LE();
      r.readI32LE();
      r.readI32LE();
      r.readI32LE();
    }

    for (let c = 0; c < cellCount; c++) {
      floorGrid[c] = r.readU32LE();
      blockGrid[c] = this.resolveObjectBlockTileIndex(r.readU32LE());
    }

    if (r.remaining >= 4) {
      const dropCnt = r.readI32LE();
      for (let d = 0; d < dropCnt && r.remaining >= 8; d++) {
        const code = r.readStrLE();
        const weight = r.readI32LE();
        maxDropCaps.set(d, weight);
        dropWeightsByCode.set(code, weight);
      }
      if (r.remaining >= 4) {
        dropRatePercent = r.readI32LE();
      }
      if (r.remaining >= 4) {
        const fixedCnt = r.readI32LE();
        for (let f = 0; f < fixedCnt && r.remaining >= 7; f++) {
          const itemCode = r.readStrLE();
          const x = r.readU8();
          const y = r.readU8();
          const prob = r.readU8();
          fixedDrops.push({
            x,
            y,
            itemCode,
            prob,
            itemTypeId: this.resolveFieldItemIndex(itemCode),
          });
        }
      }
      if (r.remaining >= 4) {
        const pathCnt = r.readI32LE();
        for (let p = 0; p < pathCnt && r.remaining >= 4; p++) {
          const ptCnt = r.readI32LE();
          const pts: Array<{ x: number; y: number }> = [];
          for (let k = 0; k < ptCnt && r.remaining >= 8; k++) {
            pts.push({ x: r.readI32LE(), y: r.readI32LE() });
          }
          patrolPaths.push(pts);
        }
      }
      if (r.remaining >= 4) {
        const monCnt = r.readI32LE();
        for (let m = 0; m < monCnt && r.remaining >= 18; m++) {
          const monsterType = r.readStrLE();
          const x = r.readU8();
          const y = r.readU8();
          const aiType = r.readI32LE();
          const hp = Math.max(1, r.readI32LE());
          const dir = r.readI32LE();
          monsterSpawns.push({ monsterType, x, y, aiType, hp, dir });
        }
      }
    }

    return {
      mapId,
      fileName,
      stem,
      version,
      maxPlayers,
      modeMask,
      width,
      height,
      spawns,
      floorGrid,
      blockGrid,
      dropRatePercent,
      maxDropCaps,
      dropWeightsByCode,
      fixedDrops,
      patrolPaths,
      monsterSpawns,
    };
  }

  private loadOrBuildSsdCaches(root: string, channels: Channel2ConfigEntry[]): void {
    const csysPath = join(root, "csysstr.ssd");
    if (existsSync(csysPath)) {
      const parsed = parseSsdFile(new Uint8Array(readFileSync(csysPath)));
      this.csysstrSsd = { container: parsed.container, c2sHash: parsed.c2sHash };
    } else {
      const w = new SmartStreamWriter().writeU32LE(0);
      const container = w.toContainer(false);
      this.csysstrSsd = { container, c2sHash: TW_CONSTANTS.SSD_ADLER_CSYSSTR };
    }

    const filterPath = join(root, "filterstr.ssd");
    if (existsSync(filterPath)) {
      const parsed = parseSsdFile(new Uint8Array(readFileSync(filterPath)));
      this.filterstrSsd = { container: parsed.container, c2sHash: parsed.c2sHash };
    } else {
      const w = new SmartStreamWriter().writeU32LE(0).writeU32LE(0);
      const container = w.toContainer(false);
      this.filterstrSsd = { container, c2sHash: TW_CONSTANTS.SSD_ADLER_FILTERSTR };
    }

    const esfnPath = join(root, "esfn.ssd");
    if (existsSync(esfnPath)) {
      const parsed = parseSsdFile(new Uint8Array(readFileSync(esfnPath)));
      this.esfnSsd = { container: parsed.container, c2sHash: parsed.c2sHash };
    } else {
      const w = new SmartStreamWriter().writeU32LE(0);
      const container = w.toContainer(false);
      this.esfnSsd = { container, c2sHash: TW_CONSTANTS.SSD_ADLER_ESFN };
    }

    // Empty fxdynimginfo.ssd (`u32_LE count = 0`)
    const dynImgW = new SmartStreamWriter().writeU32LE(0);
    const dynImgParsed = parseSsdFile(dynImgW.toSsdFile(false));
    this.fxdynimginfoSsd = { container: dynImgParsed.container, c2sHash: dynImgParsed.c2sHash };

    // Empty fxdynmapinfo.ssd (`u32_LE count = 0`)
    const dynMapW = new SmartStreamWriter().writeU32LE(0);
    const dynMapParsed = parseSsdFile(dynMapW.toSsdFile(false));
    this.fxdynmapinfoSsd = { container: dynMapParsed.container, c2sHash: dynMapParsed.c2sHash };

    // Official Taiwan stringtable.ini (`S->C 200`, `0x00594136`)
    const strTablePath = join(root, "stringtable.ini");
    if (existsSync(strTablePath)) {
      const parsed = parseSsdFile(new Uint8Array(readFileSync(strTablePath)));
      this.stringtableIni = { container: parsed.container, c2sHash: parsed.c2sHash };
      this.stringTable = parseStringTableSmartStream(parsed.inner);
    } else {
      const fallbackMap = new Map<number, string>([[1, "台灣爆爆王商城道具"]]);
      const stParsed = parseSsdFile(buildStringTableSmartStream(fallbackMap).toSsdFile(true));
      this.stringtableIni = { container: stParsed.container, c2sHash: stParsed.c2sHash };
      this.stringTable = fallbackMap;
    }

    // Default fxstock.ini (`S->C 193`) & packagemap.ini (`S->C 210`); WorldState refreshes fxstockIni from SQLite catalog
    this.rebuildShopCaches([]);

    this.rebuildNetworkSsds(channels);
  }

  rebuildShopCaches(items: FxStockShopItem[]): void {
    this.fxStockItems = items;
    const fxParsed = parseSsdFile(buildFxStockSmartStream(items).toSsdFile(true));
    this.fxstockIni = { container: fxParsed.container, c2sHash: fxParsed.c2sHash };

    const pkgEntries = items.length > 0
      ? [
          {
            packageId: 90001,
            subItemId: items[0]!.shopItemId,
            periodDays: items[0]!.durationDays || 30,
            count: Math.max(1, items[0]!.bonusOrCount || 1),
          },
        ]
      : [];
    const pkgParsed = parseSsdFile(buildPackageMapSmartStream(pkgEntries).toSsdFile(false));
    this.packagemapIni = { container: pkgParsed.container, c2sHash: pkgParsed.c2sHash };
  }

  public resolveShopItemId(assetCode: string, preferredShopId = 0): number {
    if (preferredShopId > 0 && this.fxStockItems.some((it) => it.shopItemId === preferredShopId)) {
      return preferredShopId;
    }
    const byCode = this.fxStockItems.find(
      (it) => it.itemName.toLowerCase() === assetCode.toLowerCase(),
    );
    if (byCode) return byCode.shopItemId;
    return this.fxStockItems[0]?.shopItemId ?? (preferredShopId > 0 ? preferredShopId : 1001);
  }

  rebuildNetworkSsds(channels: Channel2ConfigEntry[]): void {
    const multiW = buildMultiSvrSmartStream(
      [
        {
          name: "爆爆王台灣伺服器",
          desc: "Taiwan BnB v22 Local Server",
          flag: 1,
        },
      ],
      [
        {
          ip: this.config.publicIp,
          port: this.config.gatewayTcpPort,
          groupIndex: 0,
        },
      ],
      0
    );
    const multiParsed = parseSsdFile(multiW.toSsdFile(false));
    this.multisvrSsd = { container: multiParsed.container, c2sHash: multiParsed.c2sHash };

    const chW = buildChannel2SmartStream(channels);
    const chParsed = parseSsdFile(chW.toSsdFile(false));
    this.channel2Ssd = { container: chParsed.container, c2sHash: chParsed.c2sHash };
  }

  getMapById(mapId: number): GameMapData {
    return this.maps[mapId] ?? this.maps[0] ?? {
      mapId: 0,
      fileName: "Village00",
      stem: "Village00",
      version: 1004,
      maxPlayers: 8,
      modeMask: 1,
      width: 15,
      height: 13,
      spawns: [[{ x: 1, y: 1 }, { x: 13, y: 1 }, { x: 1, y: 11 }, { x: 13, y: 11 }]],
      floorGrid: new Uint32Array(195),
      blockGrid: new Uint32Array(195).fill(0xffffffff),
      dropRatePercent: 60,
      maxDropCaps: new Map(),
      dropWeightsByCode: new Map(),
      fixedDrops: [],
      patrolPaths: [],
      monsterSpawns: [],
    };
  }

  getDefaultMap(): GameMapData {
    return (
      this.mapsByStem.get("village00") ??
      this.mapsByStem.get("village01") ??
      this.mapsByStem.get("camp01") ??
      this.getMapById(0)
    );
  }

  getMapByStem(stem: string): GameMapData | undefined {
    const clean = stem.replace(/\.i16$/i, "").toLowerCase();
    return this.mapsByStem.get(clean) ?? this.mapsByStem.get(clean.replace(/_/g, ""));
  }

  getBomberStats(bomberId: number): BomberCharacterAttr {
    // C10 (id=10) is Random; resolve within 0..9 when clamping or return id=10 stats
    return this.bombers[bomberId] ?? this.bombers[0] ?? {
      id: 0,
      internalName: "C00",
      specialType: 0,
      bmbMin: 1,
      bmbMax: 10,
      pwrMin: 1,
      pwrMax: 7,
      spdMin: 5,
      spdMax: 7,
    };
  }
}
