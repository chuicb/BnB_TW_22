/** Codec-level failures. Kept distinct so callers can tell a hostile packet from a bug. */
export class PacketCodecError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PacketCodecError';
  }
}

/** Frame counter / keyA desync: the stream is no longer interpretable. */
export class CheckByteError extends PacketCodecError {
  constructor(message: string) {
    super(message);
    this.name = 'CheckByteError';
  }
}

/** Trailer CRC disagrees -- a corrupt or fabricated frame. */
export class ChecksumError extends PacketCodecError {
  constructor(message: string) {
    super(message);
    this.name = 'ChecksumError';
  }
}
