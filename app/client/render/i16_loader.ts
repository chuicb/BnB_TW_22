/**
 * Client-Side .i16 Graphic RLE Decoder
 * Direct TypeScript implementation of sub_678590 / sub_6707B0 / sub_66FFD0
 */

export interface DecodedSequence {
  actionId: number;
  tickDelay: number;
  frameCount: number;
  loop: boolean;
  srcX: number;
  srcY: number;
  srcW: number;
  srcH: number;
  offsetX: number;
  offsetY: number;
  pivotX: number;
  pivotY: number;
}

export interface DecodedImage {
  width: number;
  height: number;
  rgba: Uint8Array;
}

export interface DecodedI16Asset {
  sequences: DecodedSequence[];
  images: DecodedImage[];
}

export function decodeI16Graphic(buffer: ArrayBuffer): DecodedI16Asset {
  const data = new DataView(buffer);
  const u8 = new Uint8Array(buffer);

  let offset = 0;
  const nSequences = data.getUint32(offset, true);
  offset += 4;
  const formatType = data.getUint32(offset, true); // must be 2
  offset += 4;
  const nImages = data.getUint32(offset, true);
  offset += 4;
  const reserved = data.getUint32(offset, true);
  offset += 4;

  // Image dimensions
  const dims: Array<{ width: number; height: number }> = [];
  for (let i = 0; i < nImages; i++) {
    const width = data.getUint32(offset, true);
    offset += 4;
    const height = data.getUint32(offset, true);
    offset += 4;
    dims.push({ width, height });
  }

  // Sequences (48 bytes each = 12 ints)
  const sequences: DecodedSequence[] = [];
  for (let i = 0; i < nSequences; i++) {
    const actionId = data.getInt32(offset, true);
    const tickDelay = data.getInt32(offset + 4, true);
    const frameCount = data.getInt32(offset + 8, true);
    const loop = data.getInt32(offset + 12, true) !== 0;
    const srcX = data.getInt32(offset + 16, true);
    const srcY = data.getInt32(offset + 20, true);
    const srcW = data.getInt32(offset + 24, true);
    const srcH = data.getInt32(offset + 28, true);
    const offsetX = data.getInt32(offset + 32, true);
    const offsetY = data.getInt32(offset + 36, true);
    const pivotX = data.getInt32(offset + 40, true);
    const pivotY = data.getInt32(offset + 44, true);
    offset += 48;

    sequences.push({
      actionId,
      tickDelay,
      frameCount,
      loop,
      srcX,
      srcY,
      srcW,
      srcH,
      offsetX,
      offsetY,
      pivotX,
      pivotY,
    });
  }

  // Decompress images
  const images: DecodedImage[] = [];
  for (let i = 0; i < nImages; i++) {
    const chunkSize = data.getUint32(offset, true);
    offset += 4;

    const chunkData = u8.subarray(offset, offset + chunkSize);
    offset += chunkSize;

    const { width, height } = dims[i];
    const totalPixels = width * height;
    const rgba = new Uint8Array(totalPixels * 4);

    let ptr = 0;
    const firstByte = chunkData[ptr];
    const isRgb = (firstByte & 0xc0) === 0xc0;
    if (isRgb) ptr++;

    let pixelIdx = 0;
    let repeatR = 0, repeatG = 0, repeatB = 0;

    while (pixelIdx < totalPixels && ptr < chunkData.length) {
      const header = chunkData[ptr++];
      const runLen = header & 0x3f;
      const mode = (header >> 6) & 3;

      if ((header & 0x40) !== 0) {
        // Read repeat color
        if (isRgb) {
          repeatB = chunkData[ptr++];
          repeatG = chunkData[ptr++];
          repeatR = chunkData[ptr++];
        } else {
          const val = chunkData[ptr] | (chunkData[ptr + 1] << 8);
          ptr += 2;
          repeatR = ((val >> 11) & 0x1f) << 3;
          repeatG = ((val >> 5) & 0x3f) << 2;
          repeatB = (val & 0x1f) << 3;
        }
      }

      if ((header & 0x80) !== 0) {
        // Transparent run
        pixelIdx += runLen; // RGBA default is 0
      } else if ((header & 0x40) !== 0) {
        // Repeat color run
        for (let k = 0; k < runLen; k++) {
          if (pixelIdx < totalPixels) {
            const out = pixelIdx * 4;
            rgba[out] = repeatR;
            rgba[out + 1] = repeatG;
            rgba[out + 2] = repeatB;
            rgba[out + 3] = 255;
            pixelIdx++;
          }
        }
      } else {
        // Literal run
        for (let k = 0; k < runLen; k++) {
          if (pixelIdx < totalPixels) {
            const out = pixelIdx * 4;
            if (isRgb) {
              const b = chunkData[ptr++];
              const g = chunkData[ptr++];
              const r = chunkData[ptr++];
              rgba[out] = r;
              rgba[out + 1] = g;
              rgba[out + 2] = b;
              rgba[out + 3] = 255;
            } else {
              const val = chunkData[ptr] | (chunkData[ptr + 1] << 8);
              ptr += 2;
              rgba[out] = ((val >> 11) & 0x1f) << 3;
              rgba[out + 1] = ((val >> 5) & 0x3f) << 2;
              rgba[out + 2] = (val & 0x1f) << 3;
              rgba[out + 3] = 255;
            }
            pixelIdx++;
          }
        }
      }
    }

    images.push({ width, height, rgba });
  }

  return { sequences, images };
}
