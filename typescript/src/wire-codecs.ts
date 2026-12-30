export function encodeFrames(
  values: readonly Uint8Array[],
  width: number,
  invalid: () => never,
): Uint8Array {
  const maximum = 2 ** (width * 8) - 1;
  return encodeFramesWithCheck(values, width, (value) => {
    if (value.byteLength > maximum) invalid();
  });
}

export function encodeFramesWithCheck(
  values: readonly Uint8Array[],
  width: number,
  check: (value: Uint8Array) => void,
): Uint8Array {
  const output = new Uint8Array(
    values.reduce((total, value) => total + width + value.byteLength, 0),
  );
  let offset = 0;
  for (const value of values) {
    check(value);
    let remaining = value.byteLength;
    for (let index = width - 1; index >= 0; index -= 1) {
      output[offset + index] = remaining & 0xff;
      remaining = Math.floor(remaining / 256);
    }
    output.set(value, offset + width);
    offset += width + value.byteLength;
  }
  return output;
}

/** Read one frame at a time; the caller decides when to stop and whether to require EOF. */
export function frameReader(bytes: Uint8Array, width: number, invalid: () => never) {
  let offset = 0;
  return {
    next(): Uint8Array {
      if (offset + width > bytes.length) invalid();
      let length = 0;
      for (let index = 0; index < width; index += 1) {
        length = length * 256 + Number(bytes[offset + index]);
      }
      offset += width;
      if (offset + length > bytes.length) invalid();
      const value = bytes.slice(offset, offset + length);
      offset += length;
      return value;
    },
    done: () => offset === bytes.length,
  };
}

export function encodeUnsignedBE(value: number, width: number, overflow?: () => never): Uint8Array {
  const output = new Uint8Array(width);
  let remaining = BigInt(value);
  for (let index = output.length - 1; index >= 0; index -= 1) {
    output[index] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  if (remaining !== 0n) overflow?.();
  return output;
}

export function readUnsignedBE(bytes: Uint8Array): bigint {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
}

// These Buffer codecs retain the native range errors of their callers.
export function encodeBufferUint64(value: number, width: number): Buffer {
  const bytes = Buffer.alloc(width);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
}

export function encodeBufferFrameLength16(length: number, width: number): Buffer {
  const header = Buffer.alloc(width);
  header.writeUInt16BE(length);
  return header;
}

export function encodeBufferFrames16(values: readonly Uint8Array[], width: number): Buffer {
  return Buffer.concat(
    values.map((value) => Buffer.concat([encodeBufferFrameLength16(value.length, width), value])),
  );
}

/** Convert UUID text to bytes; the caller owns text and length validation. */
export function uuidToBytes(value: string): Buffer {
  return Buffer.from(value.replaceAll("-", ""), "hex");
}

export function formatUuid(bytes: Uint8Array): string {
  const hex = Buffer.from(bytes).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
