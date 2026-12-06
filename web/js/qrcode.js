// OwnCore.RDP 零依赖轻量 QR Code SVG 生成器（ISO/IEC 18004 Byte 模式，版本 1-14，M 级纠错）
// 仅用于客户端离线渲染 TOTP otpauth:// 二维码与管理员邀请链接二维码，零外部 CDN，无内联 style。

const enc = new TextEncoder();

// GF(256) 指数与对数表（本原多项式 x^8 + x^4 + x^3 + x^2 + 1 = 0x11d）
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) {
      x ^= 0x11d;
    }
  }
  for (let i = 255; i < 512; i += 1) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(ecLen) {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < ecLen; i += 1) {
    const next = new Uint8Array(poly.length + 1);
    const root = GF_EXP[i];
    for (let j = 0; j < poly.length; j += 1) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], root);
    }
    poly = next;
  }
  return poly;
}

function rsComputeRemainder(data, ecLen) {
  const gen = rsGeneratorPoly(ecLen);
  const rem = new Uint8Array(ecLen);
  for (let i = 0; i < data.length; i += 1) {
    const factor = data[i] ^ rem[0];
    rem.copyWithin(0, 1);
    rem[ecLen - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecLen; j += 1) {
        rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return rem;
}

// 版本 1..=14 在 M 级纠错（Error Correction Level M，bits = 0b00）下的 RS 分块表：
// 每项为 [totalCodewords, ecPerBlock, group1Blocks, group1Data, group2Blocks, group2Data]
const VERSION_M_SPECS = [
  null,
  [26, 10, 1, 16, 0, 0], // v1: 14 bytes
  [44, 16, 1, 28, 0, 0], // v2: 26 bytes
  [70, 26, 1, 44, 0, 0], // v3: 42 bytes
  [100, 18, 2, 32, 0, 0], // v4: 62 bytes
  [134, 24, 2, 43, 0, 0], // v5: 84 bytes
  [172, 16, 4, 27, 0, 0], // v6: 106 bytes
  [196, 18, 4, 31, 0, 0], // v7: 122 bytes
  [242, 22, 2, 38, 2, 39], // v8: 152 bytes
  [292, 22, 3, 36, 2, 37], // v9: 180 bytes
  [346, 26, 4, 43, 1, 44], // v10: 213 bytes
  [404, 30, 1, 50, 4, 51], // v11: 251 bytes
  [466, 22, 6, 36, 2, 37], // v12: 287 bytes
  [532, 22, 8, 37, 1, 38], // v13: 331 bytes
  [581, 24, 4, 40, 5, 41], // v14: 362 bytes
];

const ALIGNMENT_POSITIONS = [
  [],
  [],
  [6, 18],
  [6, 22],
  [6, 26],
  [6, 30],
  [6, 34],
  [6, 22, 38],
  [6, 24, 42],
  [6, 26, 46],
  [6, 28, 50],
  [6, 30, 54],
  [6, 32, 58],
  [6, 34, 62],
  [6, 26, 46, 66],
];

function bchFormatBits(ecBits, mask) {
  const data = (ecBits << 3) | mask;
  let rem = data;
  for (let i = 0; i < 10; i += 1) {
    rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function bchVersionBits(version) {
  let rem = version;
  for (let i = 0; i < 12; i += 1) {
    rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
  }
  return (version << 12) | rem;
}

function selectVersion(byteLen) {
  for (let v = 1; v < VERSION_M_SPECS.length; v += 1) {
    const [, , g1c, g1d, g2c, g2d] = VERSION_M_SPECS[v];
    const totalDataBytes = g1c * g1d + g2c * g2d;
    const countBits = v <= 9 ? 8 : 16;
    const requiredBits = 4 + countBits + byteLen * 8;
    if (requiredBits <= totalDataBytes * 8) {
      return v;
    }
  }
  throw new Error('二维码内容超出最大容量限制');
}

function encodeCodewords(bytes, version) {
  const [, ecPerBlock, g1c, g1d, g2c, g2d] = VERSION_M_SPECS[version];
  const totalDataBytes = g1c * g1d + g2c * g2d;
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i -= 1) {
      bits.push((val >>> i) & 1);
    }
  };

  // Byte mode indicator (0100)
  pushBits(0b0100, 4);
  pushBits(bytes.length, version <= 9 ? 8 : 16);
  for (const b of bytes) {
    pushBits(b, 8);
  }
  const terminator = Math.min(4, totalDataBytes * 8 - bits.length);
  pushBits(0, terminator);
  while (bits.length % 8 !== 0) {
    bits.push(0);
  }

  const dataBytes = new Uint8Array(totalDataBytes);
  let idx = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let val = 0;
    for (let j = 0; j < 8; j += 1) {
      val = (val << 1) | bits[i + j];
    }
    dataBytes[idx++] = val;
  }
  let padToggle = 0;
  while (idx < totalDataBytes) {
    dataBytes[idx++] = padToggle === 0 ? 0xec : 0x11;
    padToggle ^= 1;
  }

  // 分块计算 RS 纠错码并交错输出
  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;
  const blockCounts = [
    [g1c, g1d],
    [g2c, g2d],
  ];
  for (const [count, len] of blockCounts) {
    for (let b = 0; b < count; b += 1) {
      const slice = dataBytes.subarray(offset, offset + len);
      offset += len;
      dataBlocks.push(slice);
      ecBlocks.push(rsComputeRemainder(slice, ecPerBlock));
    }
  }

  const maxDataLen = Math.max(g1d, g2d);
  const out = [];
  for (let i = 0; i < maxDataLen; i += 1) {
    for (const blk of dataBlocks) {
      if (i < blk.length) out.push(blk[i]);
    }
  }
  for (let i = 0; i < ecPerBlock; i += 1) {
    for (const ec of ecBlocks) {
      out.push(ec[i]);
    }
  }
  return new Uint8Array(out);
}

function buildMatrix(version, codewords, maskPattern) {
  const size = version * 4 + 17;
  const modules = Array.from({ length: size }, () => new Uint8Array(size));
  const isFunction = Array.from({ length: size }, () => new Uint8Array(size));

  const setFunc = (r, c, dark) => {
    if (r >= 0 && r < size && c >= 0 && c < size) {
      modules[r][c] = dark ? 1 : 0;
      isFunction[r][c] = 1;
    }
  };

  // Finder patterns + separators
  const placeFinder = (top, left) => {
    for (let r = -1; r <= 7; r += 1) {
      for (let c = -1; c <= 7; c += 1) {
        const dark =
          (r >= 0 && r <= 6 && (c === 0 || c === 6)) ||
          (c >= 0 && c <= 6 && (r === 0 || r === 6)) ||
          (r >= 2 && r <= 4 && c >= 2 && c <= 4);
        setFunc(top + r, left + c, dark);
      }
    }
  };
  placeFinder(0, 0);
  placeFinder(0, size - 7);
  placeFinder(size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i += 1) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  // Alignment patterns
  const align = ALIGNMENT_POSITIONS[version];
  for (const r0 of align) {
    for (const c0 of align) {
      if (isFunction[r0][c0]) continue;
      for (let dr = -2; dr <= 2; dr += 1) {
        for (let dc = -2; dc <= 2; dc += 1) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setFunc(r0 + dr, c0 + dc, dist !== 1);
        }
      }
    }
  }

  // Reserve format info & dark module
  for (let i = 0; i <= 8; i += 1) {
    if (i !== 6) {
      setFunc(8, i, false);
      setFunc(i, 8, false);
    }
  }
  for (let i = 0; i < 8; i += 1) {
    setFunc(8, size - 1 - i, false);
  }
  for (let i = 0; i < 7; i += 1) {
    setFunc(size - 1 - i, 8, false);
  }
  setFunc(size - 8, 8, true);

  // Version info (v >= 7)
  if (version >= 7) {
    const vBits = bchVersionBits(version);
    for (let i = 0; i < 18; i += 1) {
      const bit = ((vBits >>> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setFunc(a, b, bit);
      setFunc(b, a, bit);
    }
  }

  // Data mapping + masking
  const maskFns = [
    (r, c) => (r + c) % 2 === 0,
    (r) => r % 2 === 0,
    (_, c) => c % 3 === 0,
    (r, c) => (r + c) % 3 === 0,
    (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
    (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
    (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
    (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
  ];
  const maskFn = maskFns[maskPattern];

  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    const upward = ((right + 1) & 2) === 0;
    for (let vert = 0; vert < size; vert += 1) {
      const r = upward ? size - 1 - vert : vert;
      for (let j = 0; j < 2; j += 1) {
        const c = right - j;
        if (isFunction[r][c]) continue;
        let dark = false;
        if (bitIdx < totalBits) {
          dark = ((codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1) === 1;
          bitIdx += 1;
        }
        if (maskFn(r, c)) {
          dark = !dark;
        }
        modules[r][c] = dark ? 1 : 0;
      }
    }
  }

  // Write format info (EC Level M = 0b00), bit 0 = LSB, bit 14 = MSB (ISO/IEC 18004)
  const fmt = bchFormatBits(0b00, maskPattern);
  for (let i = 0; i < 15; i += 1) {
    const bit = ((fmt >>> i) & 1) === 1;
    if (i < 6) {
      setFunc(i, 8, bit);
    } else if (i < 8) {
      setFunc(i + 1, 8, bit);
    } else {
      setFunc(size - 15 + i, 8, bit);
    }
  }
  for (let i = 0; i < 15; i += 1) {
    const bit = ((fmt >>> i) & 1) === 1;
    if (i < 8) {
      setFunc(8, size - 1 - i, bit);
    } else if (i < 9) {
      setFunc(8, 15 - i, bit);
    } else {
      setFunc(8, 14 - i, bit);
    }
  }
  setFunc(size - 8, 8, true);

  return modules;
}

function penaltyScore(modules) {
  const n = modules.length;
  let score = 0;
  let darkCount = 0;

  for (let r = 0; r < n; r += 1) {
    let runColor = modules[r][0];
    let runLen = 1;
    for (let c = 1; c < n; c += 1) {
      if (modules[r][c] === runColor) {
        runLen += 1;
      } else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runColor = modules[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
  }

  for (let c = 0; c < n; c += 1) {
    let runColor = modules[0][c];
    let runLen = 1;
    for (let r = 1; r < n; r += 1) {
      if (modules[r][c] === runColor) {
        runLen += 1;
      } else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runColor = modules[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
  }

  for (let r = 0; r < n - 1; r += 1) {
    for (let c = 0; c < n - 1; c += 1) {
      const v = modules[r][c];
      if (v === modules[r][c + 1] && v === modules[r + 1][c] && v === modules[r + 1][c + 1]) {
        score += 3;
      }
    }
  }

  for (let r = 0; r < n; r += 1) {
    for (let c = 0; c < n; c += 1) {
      if (modules[r][c]) darkCount += 1;
    }
  }
  const k = Math.floor(Math.abs(darkCount * 20 - n * n * 10) / (n * n));
  score += k * 10;
  return score;
}

/**
 * 编码任意 UTF-8 文本为 QR 布尔矩阵。
 * @param {string} text
 * @returns {{ version: number, size: number, modules: Uint8Array[] }}
 */
export function encodeQrMatrix(text) {
  const bytes = enc.encode(String(text ?? ''));
  const version = selectVersion(bytes.length);
  const codewords = encodeCodewords(bytes, version);

  let bestModules = null;
  let bestScore = Infinity;
  for (let mask = 0; mask < 8; mask += 1) {
    const m = buildMatrix(version, codewords, mask);
    const s = penaltyScore(m);
    if (s < bestScore) {
      bestScore = s;
      bestModules = m;
    }
  }
  return {
    version,
    size: bestModules.length,
    modules: bestModules,
  };
}

/**
 * 生成无内联样式属性（CSP 安全）的紧凑矢量 SVG 字符串。
 * @param {string} text
 * @param {{ quietZone?: number, label?: string }} [opts]
 */
export function renderQrSvg(text, opts = {}) {
  const quiet = Number.isInteger(opts.quietZone) ? opts.quietZone : 4;
  const { size, modules } = encodeQrMatrix(text);
  const total = size + quiet * 2;
  const parts = [];
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (modules[r][c]) {
        parts.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
      }
    }
  }
  const label = (opts.label || '二维码').replace(/["&<>]/g, '');
  return `<svg class="qr-svg" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" role="img" aria-label="${label}" shape-rendering="crispEdges"><rect width="${total}" height="${total}" fill="#FFFFFF"/><path d="${parts.join('')}" fill="#09090B"/></svg>`;
}
