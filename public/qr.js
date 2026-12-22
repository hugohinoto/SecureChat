// Minimal QR encoder (byte mode, error-correction level M, versions 1-10),
// enough for the verification payload (~125 bytes). No storage, no network.
// Rendering is left to the caller; this returns a boolean module matrix.

const TOTAL_CODEWORDS = [26, 44, 70, 100, 134, 172, 196, 242, 292, 346];
const EC_PER_BLOCK_M = [10, 16, 26, 18, 24, 16, 18, 22, 22, 26];
const NUM_BLOCKS_M = [1, 1, 1, 2, 2, 4, 4, 4, 5, 5];
const REMAINDER_BITS = [0, 7, 7, 7, 7, 7, 0, 0, 0, 0];
const ALIGNMENT_CENTERS = [
  [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34],
  [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]
];

// GF(256) with primitive polynomial 0x11D.
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x; GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
}
function gfMul(a, b) {
  return a && b ? GF_EXP[GF_LOG[a] + GF_LOG[b]] : 0;
}
function rsDivisor(degree) {
  const result = new Uint8Array(degree);
  result[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < degree; j++) {
      result[j] = gfMul(result[j], root);
      if (j + 1 < degree) result[j] ^= result[j + 1];
    }
    root = gfMul(root, 0x02);
  }
  return result;
}
function rsRemainder(data, divisor) {
  const result = new Uint8Array(divisor.length);
  for (const byte of data) {
    const factor = byte ^ result[0];
    result.copyWithin(0, 1);
    result[result.length - 1] = 0;
    for (let i = 0; i < divisor.length; i++) {
      result[i] ^= gfMul(divisor[i], factor);
    }
  }
  return result;
}

function dataCodewords(version) {
  return TOTAL_CODEWORDS[version - 1] -
    EC_PER_BLOCK_M[version - 1] * NUM_BLOCKS_M[version - 1];
}

function encodeDataCodewords(bytes, version) {
  const capacityBits = dataCodewords(version) * 8;
  const bits = [];
  const push = (value, length) => {
    for (let i = length - 1; i >= 0; i--) bits.push((value >>> i) & 1);
  };
  push(0b0100, 4); // byte mode
  push(bytes.length, version <= 9 ? 8 : 16);
  for (const byte of bytes) push(byte, 8);
  push(0, Math.min(4, capacityBits - bits.length)); // terminator
  while (bits.length % 8) bits.push(0);
  const padBytes = [0xec, 0x11];
  for (let i = 0; bits.length < capacityBits; i++) push(padBytes[i % 2], 8);
  const result = new Uint8Array(bits.length / 8);
  bits.forEach((bit, index) => { result[index >> 3] |= bit << (7 - (index & 7)); });
  return result;
}

function interleaveWithEc(data, version) {
  const numBlocks = NUM_BLOCKS_M[version - 1];
  const ecLength = EC_PER_BLOCK_M[version - 1];
  const shortBlockLength = Math.floor(data.length / numBlocks);
  const longBlocks = data.length % numBlocks;
  const divisor = rsDivisor(ecLength);
  const blocks = [];
  let offset = 0;
  for (let i = 0; i < numBlocks; i++) {
    const length = shortBlockLength + (i >= numBlocks - longBlocks ? 1 : 0);
    const block = data.slice(offset, offset + length);
    offset += length;
    blocks.push({ data: block, ec: rsRemainder(block, divisor) });
  }
  const result = [];
  const maxData = Math.max(...blocks.map(block => block.data.length));
  for (let i = 0; i < maxData; i++) {
    for (const block of blocks) if (i < block.data.length) result.push(block.data[i]);
  }
  for (let i = 0; i < ecLength; i++) {
    for (const block of blocks) result.push(block.ec[i]);
  }
  return Uint8Array.from(result);
}

function formatBits(mask) {
  // EC level M indicator is 00; data = indicator(2) + mask(3), BCH(15,5).
  const data = mask;
  let rem = data;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  return ((data << 10) | rem) ^ 0x5412;
}
function versionBits(version) {
  let rem = version;
  for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
  return (version << 12) | rem;
}

const MASK_FUNCTIONS = [
  (x, y) => (x + y) % 2 === 0,
  (x, y) => y % 2 === 0,
  (x) => x % 3 === 0,
  (x, y) => (x + y) % 3 === 0,
  (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
  (x, y) => (x * y) % 2 + (x * y) % 3 === 0,
  (x, y) => ((x * y) % 2 + (x * y) % 3) % 2 === 0,
  (x, y) => ((x + y) % 2 + (x * y) % 3) % 2 === 0
];

function buildMatrix(version, codewords, mask) {
  const size = version * 4 + 17;
  const modules = Array.from({ length: size }, () => new Array(size).fill(false));
  const isFunction = Array.from({ length: size }, () => new Array(size).fill(false));
  const set = (x, y, dark) => {
    if (0 <= x && x < size && 0 <= y && y < size) {
      modules[y][x] = dark; isFunction[y][x] = true;
    }
  };
  // Timing patterns
  for (let i = 0; i < size; i++) {
    set(6, i, i % 2 === 0);
    set(i, 6, i % 2 === 0);
  }
  // Finder patterns with separators
  const finder = (cx, cy) => {
    for (let dy = -4; dy <= 4; dy++) {
      for (let dx = -4; dx <= 4; dx++) {
        const dist = Math.max(Math.abs(dx), Math.abs(dy));
        set(cx + dx, cy + dy, dist !== 2 && dist !== 4);
      }
    }
  };
  finder(3, 3); finder(size - 4, 3); finder(3, size - 4);
  // Alignment patterns
  const centers = ALIGNMENT_CENTERS[version - 1];
  for (const cy of centers) {
    for (const cx of centers) {
      if ((cx === centers[0] && cy === centers[0]) ||
          (cx === centers[0] && cy === centers[centers.length - 1]) ||
          (cx === centers[centers.length - 1] && cy === centers[0])) continue;
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) {
          set(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
        }
      }
    }
  }
  // Reserve format information areas (filled after mask choice)
  const reserveFormat = () => {
    for (let i = 0; i < 9; i++) { if (i !== 6) { set(8, i, false); set(i, 8, false); } }
    for (let i = 0; i < 8; i++) { set(size - 1 - i, 8, false); set(8, size - 1 - i, false); }
    set(8, size - 8, true); // dark module
  };
  reserveFormat();
  if (version >= 7) {
    for (let i = 0; i < 18; i++) {
      const bit = ((versionBits(version) >>> i) & 1) !== 0;
      set(size - 11 + (i % 3), Math.floor(i / 3), bit);
      set(Math.floor(i / 3), size - 11 + (i % 3), bit);
    }
  }
  // Data placement, zigzag from bottom right
  let bitIndex = 0;
  const totalBits = codewords.length * 8 + REMAINDER_BITS[version - 1];
  const getBit = (index) => index < codewords.length * 8
    ? (codewords[index >> 3] >>> (7 - (index & 7))) & 1
    : 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const upward = ((right + 1) & 2) === 0;
        const y = upward ? size - 1 - vert : vert;
        if (!isFunction[y][x] && bitIndex < totalBits) {
          let dark = getBit(bitIndex++) === 1;
          if (MASK_FUNCTIONS[mask](x, y)) dark = !dark;
          modules[y][x] = dark;
        }
      }
    }
  }
  // Format information
  const bits = formatBits(mask);
  const getFormatBit = (i) => ((bits >>> i) & 1) !== 0;
  for (let i = 0; i <= 5; i++) set(8, i, getFormatBit(i));
  set(8, 7, getFormatBit(6));
  set(8, 8, getFormatBit(7));
  set(7, 8, getFormatBit(8));
  for (let i = 9; i < 15; i++) set(14 - i, 8, getFormatBit(i));
  for (let i = 0; i < 8; i++) set(size - 1 - i, 8, getFormatBit(i));
  for (let i = 8; i < 15; i++) set(8, size - 15 + i, getFormatBit(i));
  set(8, size - 8, true);
  return modules;
}

function penaltyScore(modules) {
  const size = modules.length;
  let score = 0;
  const runs = (line) => {
    let total = 0, runColor = line[0], runLength = 1;
    for (let i = 1; i <= line.length; i++) {
      if (i < line.length && line[i] === runColor) { runLength++; continue; }
      if (runLength >= 5) total += 3 + (runLength - 5);
      runColor = line[i]; runLength = 1;
    }
    return total;
  };
  for (let y = 0; y < size; y++) {
    score += runs(modules[y]);
    score += runs(modules.map(row => row[y]));
  }
  for (let y = 0; y < size - 1; y++) {
    for (let x = 0; x < size - 1; x++) {
      const color = modules[y][x];
      if (color === modules[y][x + 1] && color === modules[y + 1][x] &&
          color === modules[y + 1][x + 1]) score += 3;
    }
  }
  const pattern = [true, false, true, true, true, false, true, false, false, false, false];
  const reversed = [...pattern].reverse();
  const matches = (line, offset, pat) => pat.every((bit, i) => line[offset + i] === bit);
  for (let y = 0; y < size; y++) {
    const row = modules[y];
    const col = modules.map(r => r[y]);
    for (let i = 0; i + pattern.length <= size; i++) {
      if (matches(row, i, pattern) || matches(row, i, reversed)) score += 40;
      if (matches(col, i, pattern) || matches(col, i, reversed)) score += 40;
    }
  }
  let dark = 0;
  for (const row of modules) for (const cell of row) if (cell) dark++;
  const percent = dark * 100 / (size * size);
  score += Math.floor(Math.abs(percent - 50) / 5) * 10;
  return score;
}

export function encodeQrMatrix(text) {
  const bytes = new TextEncoder().encode(text);
  let version = 0;
  for (let v = 1; v <= 10; v++) {
    const headerBits = 4 + (v <= 9 ? 8 : 16);
    if (headerBits + bytes.length * 8 <= dataCodewords(v) * 8) { version = v; break; }
  }
  if (!version) throw new Error("QR_PAYLOAD_TOO_LARGE");
  const codewords = interleaveWithEc(encodeDataCodewords(bytes, version), version);
  let best = null, bestScore = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    const modules = buildMatrix(version, codewords, mask);
    const score = penaltyScore(modules);
    if (score < bestScore) { bestScore = score; best = modules; }
  }
  return best;
}

export function drawQrToCanvas(canvas, text) {
  const modules = encodeQrMatrix(text);
  const size = modules.length;
  const quiet = 4;
  const scale = Math.max(2, Math.floor(264 / (size + quiet * 2)));
  canvas.width = (size + quiet * 2) * scale;
  canvas.height = canvas.width;
  const context = canvas.getContext("2d");
  context.fillStyle = "#ffffff";
  context.fillRect(0, 0, canvas.width, canvas.height);
  context.fillStyle = "#000000";
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      if (modules[y][x]) {
        context.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
      }
    }
  }
}
