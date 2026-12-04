"use strict";
// Small QR code generator (ISO 18004): byte mode, error correction level L, versions 1 to 10.
// Made here so the two-step secret never leaves the browser.
const qrMatrix = (() => {
  // Per version: error correction codewords per block, number of blocks, total codewords, alignment positions.
  const VERSIONS = [
    [7, 1, 26, []], [10, 1, 44, [6, 18]], [15, 1, 70, [6, 22]], [20, 1, 100, [6, 26]], [26, 1, 134, [6, 30]],
    [18, 2, 172, [6, 34]], [20, 2, 196, [6, 22, 38]], [24, 2, 242, [6, 24, 42]], [30, 2, 292, [6, 26, 46]],
    [18, 4, 346, [6, 28, 50]],
  ];

  // Multiplication in GF(256) with polynomial 0x11d.
  const multiply = (a, b) => {
    let result = 0;
    for (let i = 7; i >= 0; i--) {
      result = (result << 1) ^ ((result >> 7) * 0x11d);
      if ((b >> i) & 1) result ^= a;
    }
    return result;
  };

  // Reed-Solomon remainder of one block.
  const correction = (data, length) => {
    const divisor = new Array(length).fill(0);
    divisor[length - 1] = 1;
    let root = 1;
    for (let i = 0; i < length; i++) {
      for (let j = 0; j < length; j++) divisor[j] = multiply(divisor[j], root) ^ (divisor[j + 1] || 0);
      root = multiply(root, 2);
    }
    const rest = new Array(length).fill(0);
    for (const byte of data) {
      const factor = byte ^ rest.shift();
      rest.push(0);
      divisor.forEach((d, i) => { rest[i] ^= multiply(d, factor); });
    }
    return rest;
  };

  // The data and correction codewords, interleaved over the blocks.
  const codewords = (bytes, version) => {
    const [ecc, blocks, total] = VERSIONS[version - 1];
    const size = total - ecc * blocks;
    const bits = [];
    const push = (value, length) => { for (let i = length - 1; i >= 0; i--) bits.push((value >> i) & 1); };
    push(4, 4);
    push(bytes.length, version < 10 ? 8 : 16);
    bytes.forEach((b) => push(b, 8));
    push(0, Math.min(4, size * 8 - bits.length));
    push(0, (8 - (bits.length % 8)) % 8);
    for (let pad = 0xec; bits.length < size * 8; pad ^= 0xec ^ 0x11) push(pad, 8);
    const data = [];
    for (let i = 0; i < bits.length; i += 8) data.push(parseInt(bits.slice(i, i + 8).join(""), 2));
    // Later blocks are one byte longer when the data does not divide evenly.
    const short = Math.floor(size / blocks);
    const parts = [];
    for (let i = 0, at = 0; i < blocks; i++) {
      const length = short + (i >= blocks - (size % blocks) ? 1 : 0);
      parts.push(data.slice(at, at + length));
      at += length;
    }
    const checks = parts.map((part) => correction(part, ecc));
    const result = [];
    for (let i = 0; i <= short; i++) parts.forEach((part) => { if (i < part.length) result.push(part[i]); });
    for (let i = 0; i < ecc; i++) checks.forEach((check) => result.push(check[i]));
    return result;
  };

  // How hard a pattern is to scan; the mask with the lowest score is used.
  const penalty = (m) => {
    let score = 0, dark = 0;
    const n = m.length;
    for (const lines of [m, m.map((_, x) => m.map((row) => row[x]))]) {
      for (const line of lines) {
        for (let i = 1, run = 1; i < n; i++) {
          run = line[i] === line[i - 1] ? run + 1 : 1;
          if (run === 5) score += 3; else if (run > 5) score += 1;
        }
        const text = line.map(Number).join("");
        score += 40 * ((text.match(/(?=10111010000|00001011101)/g) || []).length);
      }
    }
    for (let y = 0; y < n; y++) {
      for (let x = 0; x < n; x++) {
        if (m[y][x]) dark++;
        if (x && y && m[y][x] === m[y][x - 1] && m[y][x] === m[y - 1][x] && m[y][x] === m[y - 1][x - 1]) score += 3;
      }
    }
    return score + 10 * Math.floor(Math.abs((dark * 100) / (n * n) - 50) / 5);
  };

  // Rows of booleans (true = dark) for the text, or null when it is too long.
  return (text) => {
    const bytes = Array.from(new TextEncoder().encode(text));
    const version = VERSIONS.findIndex(([ecc, blocks, total], i) => bytes.length + (i < 9 ? 2 : 3) <= total - ecc * blocks) + 1;
    if (!version) return null;
    const size = 17 + 4 * version;
    const grid = Array.from({ length: size }, () => new Array(size).fill(false));
    const fixed = Array.from({ length: size }, () => new Array(size).fill(false));
    const set = (x, y, dark) => { grid[y][x] = Boolean(dark); fixed[y][x] = true; };

    for (let i = 0; i < size; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
    // Finder patterns with their light border.
    for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]]) {
      for (let dy = -4; dy <= 4; dy++) {
        for (let dx = -4; dx <= 4; dx++) {
          const ring = Math.max(Math.abs(dx), Math.abs(dy));
          const x = cx + dx, y = cy + dy;
          if (x >= 0 && x < size && y >= 0 && y < size) set(x, y, ring !== 2 && ring !== 4);
        }
      }
    }
    const align = VERSIONS[version - 1][3];
    const last = align.length - 1;
    align.forEach((cx, i) => align.forEach((cy, j) => {
      if ((i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0)) return;
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) set(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
      }
    }));
    // Format information: level L (01) and the mask, protected by a BCH code.
    const format = (mask) => {
      const data = 8 | mask;
      let rest = data;
      for (let i = 0; i < 10; i++) rest = (rest << 1) ^ ((rest >> 9) * 0x537);
      const bits = ((data << 10) | rest) ^ 0x5412;
      const bit = (i) => (bits >> i) & 1;
      for (let i = 0; i <= 5; i++) set(8, i, bit(i));
      set(8, 7, bit(6));
      set(8, 8, bit(7));
      set(7, 8, bit(8));
      for (let i = 9; i < 15; i++) set(14 - i, 8, bit(i));
      for (let i = 0; i < 8; i++) set(size - 1 - i, 8, bit(i));
      for (let i = 8; i < 15; i++) set(8, size - 15 + i, bit(i));
      set(8, size - 8, 1);
    };
    format(0);
    if (version >= 7) {
      let rest = version;
      for (let i = 0; i < 12; i++) rest = (rest << 1) ^ ((rest >> 11) * 0x1f25);
      const bits = (version << 12) | rest;
      for (let i = 0; i < 18; i++) {
        const a = size - 11 + (i % 3), b = Math.floor(i / 3);
        set(a, b, (bits >> i) & 1);
        set(b, a, (bits >> i) & 1);
      }
    }
    // Data in two-module columns, zigzag from the bottom right.
    const data = codewords(bytes, version);
    let index = 0;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (let step = 0; step < size; step++) {
        for (const x of [right, right - 1]) {
          const y = (right + 1) & 2 ? step : size - 1 - step;
          if (!fixed[y][x] && index < data.length * 8) {
            grid[y][x] = Boolean((data[index >> 3] >> (7 - (index & 7))) & 1);
            index++;
          }
        }
      }
    }
    const MASKS = [(x, y) => (x + y) % 2, (x, y) => y % 2, (x) => x % 3, (x, y) => (x + y) % 3,
      (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2, (x, y) => ((x * y) % 2) + ((x * y) % 3),
      (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2, (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2];
    const flip = (mask) => grid.forEach((row, y) => row.forEach((dark, x) => {
      if (!fixed[y][x] && MASKS[mask](x, y) === 0) row[x] = !dark;
    }));
    let best = 0, lowest = Infinity;
    for (let mask = 0; mask < 8; mask++) {
      flip(mask);
      format(mask);
      const score = penalty(grid);
      if (score < lowest) { lowest = score; best = mask; }
      flip(mask);
    }
    flip(best);
    format(best);
    return grid;
  };
})();

// The code as a canvas: black on white with the required quiet border, also in the dark theme.
function qrCanvas(text, label) {
  const grid = qrMatrix(text);
  if (!grid) return null;
  const scale = 5, border = 4;
  const canvas = document.createElement("canvas");
  canvas.width = canvas.height = (grid.length + 2 * border) * scale;
  canvas.className = "qr";
  canvas.setAttribute("role", "img");
  canvas.setAttribute("aria-label", label);
  const context = canvas.getContext("2d");
  context.fillStyle = "#fff";
  context.fillRect(0, 0, canvas.width, canvas.height);
  context.fillStyle = "#000";
  grid.forEach((row, y) => row.forEach((dark, x) => {
    if (dark) context.fillRect((x + border) * scale, (y + border) * scale, scale, scale);
  }));
  return canvas;
}
