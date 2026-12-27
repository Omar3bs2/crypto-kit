/* =====================================================================
   DES Engine — Exact tables & logic from des_menu_gui.py
   Supports Encryption (K1..K16) & Decryption (K16..K1) + round-trip check
   with interactive 8 S-Box lookup & exact Python line mappings.
   ===================================================================== */

window.DES_ENGINE = (function () {
  const PC1_TABLE = [
    57, 49, 41, 33, 25, 17,  9,
     1, 58, 50, 42, 34, 26, 18,
    10,  2, 59, 51, 43, 35, 27,
    19, 11,  3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
     7, 62, 54, 46, 38, 30, 22,
    14,  6, 61, 53, 45, 37, 29,
    21, 13,  5, 28, 20, 12,  4
  ];

  const SHIFT_SCHEDULE = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

  const PC2_TABLE = [
    14, 17, 11, 24,  1,  5,
     3, 28, 15,  6, 21, 10,
    23, 19, 12,  4, 26,  8,
    16,  7, 27, 20, 13,  2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32
  ];

  const IP_TABLE = [
    58, 50, 42, 34, 26, 18, 10,  2,
    60, 52, 44, 36, 28, 20, 12,  4,
    62, 54, 46, 38, 30, 22, 14,  6,
    64, 56, 48, 40, 32, 24, 16,  8,
    57, 49, 41, 33, 25, 17,  9,  1,
    59, 51, 43, 35, 27, 19, 11,  3,
    61, 53, 45, 37, 29, 21, 13,  5,
    63, 55, 47, 39, 31, 23, 15,  7
  ];

  const E_TABLE = [
    32,  1,  2,  3,  4,  5,
     4,  5,  6,  7,  8,  9,
     8,  9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32,  1
  ];

  const S_BOXES = [
    [
      [14,  4, 13,  1,  2, 15, 11,  8,  3, 10,  6, 12,  5,  9,  0,  7],
      [ 0, 15,  7,  4, 14,  2, 13,  1, 10,  6, 12, 11,  9,  5,  3,  8],
      [ 4,  1, 14,  8, 13,  6,  2, 11, 15, 12,  9,  7,  3, 10,  5,  0],
      [15, 12,  8,  2,  4,  9,  1,  7,  5, 11,  3, 14, 10,  0,  6, 13]
    ],
    [
      [15,  1,  8, 14,  6, 11,  3,  4,  9,  7,  2, 13, 12,  0,  5, 10],
      [ 3, 13,  4,  7, 15,  2,  8, 14, 12,  0,  1, 10,  6,  9, 11,  5],
      [ 0, 14,  7, 11, 10,  4, 13,  1,  5,  8, 12,  6,  9,  3,  2, 15],
      [13,  8, 10,  1,  3, 15,  4,  2, 11,  6,  7, 12,  0,  5, 14,  9]
    ],
    [
      [10,  0,  9, 14,  6,  3, 15,  5,  1, 13, 12,  7, 11,  4,  2,  8],
      [13,  7,  0,  9,  3,  4,  6, 10,  2,  8,  5, 14, 12, 11, 15,  1],
      [13,  6,  4,  9,  8, 15,  3,  0, 11,  1,  2, 12,  5, 10, 14,  7],
      [ 1, 10, 13,  0,  6,  9,  8,  7,  4, 15, 14,  3, 11,  5,  2, 12]
    ],
    [
      [ 7, 13, 14,  3,  0,  6,  9, 10,  1,  2,  8,  5, 11, 12,  4, 15],
      [13,  8, 11,  5,  6, 15,  0,  3,  4,  7,  2, 12,  1, 10, 14,  9],
      [10,  6,  9,  0, 12, 11,  7, 13, 15,  1,  3, 14,  5,  2,  8,  4],
      [ 3, 15,  0,  6, 10,  1, 13,  8,  9,  4,  5, 11, 12,  7,  2, 14]
    ],
    [
      [ 2, 12,  4,  1,  7, 10, 11,  6,  8,  5,  3, 15, 13,  0, 14,  9],
      [14, 11,  2, 12,  4,  7, 13,  1,  5,  0, 15, 10,  3,  9,  8,  6],
      [ 4,  2,  1, 11, 10, 13,  7,  8, 15,  9, 12,  5,  6,  3,  0, 14],
      [11,  8, 12,  7,  1, 14,  2, 13,  6, 15,  0,  9, 10,  4,  5,  3]
    ],
    [
      [12,  1, 10, 15,  9,  2,  6,  8,  0, 13,  3,  4, 14,  7,  5, 11],
      [10, 15,  4,  2,  7, 12,  9,  5,  6,  1, 13, 14,  0, 11,  3,  8],
      [ 9, 14, 15,  5,  2,  8, 12,  3,  7,  0,  4, 10,  1, 13, 11,  6],
      [ 4,  3,  2, 12,  9,  5, 15, 10, 11, 14,  1,  7,  6,  0,  8, 13]
    ],
    [
      [ 4, 11,  2, 14, 15,  0,  8, 13,  3, 12,  9,  7,  5, 10,  6,  1],
      [13,  0, 11,  7,  4,  9,  1, 10, 14,  3,  5, 12,  2, 15,  8,  6],
      [ 1,  4, 11, 13, 12,  3,  7, 14, 10, 15,  6,  8,  0,  5,  9,  2],
      [ 6, 11, 13,  8,  1,  4, 10,  7,  9,  5,  0, 15, 14,  2,  3, 12]
    ],
    [
      [13,  2,  8,  4,  6, 15, 11,  1, 10,  9,  3, 14,  5,  0, 12,  7],
      [ 1, 15, 13,  8, 10,  3,  7,  4, 12,  5,  6, 11,  0, 14,  9,  2],
      [ 7, 11,  4,  1,  9, 12, 14,  2,  0,  6, 10, 13, 15,  3,  5,  8],
      [ 2,  1, 14,  7,  4, 10,  8, 13, 15, 12,  9,  0,  3,  5,  6, 11]
    ]
  ];

  const P_TABLE = [
    16,  7, 20, 21,
    29, 12, 28, 17,
     1, 15, 23, 26,
     5, 18, 31, 10,
     2,  8, 24, 14,
    32, 27,  3,  9,
    19, 13, 30,  6,
    22, 11,  4, 25
  ];

  const FP_TABLE = [
    40,  8, 48, 16, 56, 24, 64, 32,
    39,  7, 47, 15, 55, 23, 63, 31,
    38,  6, 46, 14, 54, 22, 62, 30,
    37,  5, 45, 13, 53, 21, 61, 29,
    36,  4, 44, 12, 52, 20, 60, 28,
    35,  3, 43, 11, 51, 19, 59, 27,
    34,  2, 42, 10, 50, 18, 58, 26,
    33,  1, 41,  9, 49, 17, 57, 25
  ];

  function validateHex64(hexStr, label = "Input") {
    const cleaned = String(hexStr ?? "").trim().toUpperCase();
    if (cleaned.length !== 16) {
      throw new Error(`${label} must be exactly 16 hexadecimal characters (got ${cleaned.length}).`);
    }
    if (!/^[0-9A-F]{16}$/.test(cleaned)) {
      throw new Error(`${label} contains non-hexadecimal characters.`);
    }
    return cleaned;
  }

  function hexToBin64(hexStr) {
    return BigInt("0x" + hexStr).toString(2).padStart(64, "0");
  }

  function binToHex(binStr) {
    const hexLen = Math.ceil(binStr.length / 4);
    return BigInt("0b" + binStr).toString(16).toUpperCase().padStart(hexLen, "0");
  }

  function groupBits(b, size = 4) {
    return b.match(new RegExp(`.{1,${size}}`, "g")).join(" ");
  }

  function permute(bitString, table) {
    let out = "";
    for (let i = 0; i < table.length; i++) out += bitString[table[i] - 1];
    return out;
  }

  function xorBits(a, b) {
    let out = "";
    for (let i = 0; i < a.length; i++) out += a[i] !== b[i] ? "1" : "0";
    return out;
  }

  function circularLeftShift(bits, shifts) {
    return bits.slice(shifts) + bits.slice(0, shifts);
  }

  function generateRoundKeys(key64) {
    const key56 = permute(key64, PC1_TABLE);
    let C = key56.slice(0, 28);
    let D = key56.slice(28);
    const C0 = C, D0 = D;
    const keys = [];
    for (let r = 0; r < 16; r++) {
      const shift = SHIFT_SCHEDULE[r];
      C = circularLeftShift(C, shift);
      D = circularLeftShift(D, shift);
      const combined = C + D;
      const Ki = permute(combined, PC2_TABLE);
      keys.push({ round: r + 1, shift, C, D, bits: Ki, hex: binToHex(Ki) });
    }
    return { key56, C0, D0, keys };
  }

  function sboxSub(xor48) {
    const details = [];
    let out32 = "";
    for (let i = 0; i < 8; i++) {
      const g = xor48.slice(i * 6, (i + 1) * 6);
      const rowBits = g[0] + g[5];
      const colBits = g.slice(1, 5);
      const row = parseInt(rowBits, 2);
      const col = parseInt(colBits, 2);
      const val = S_BOXES[i][row][col];
      const out4 = val.toString(2).padStart(4, "0");
      out32 += out4;
      details.push({ box: i + 1, group: g, rowBits, row, colBits, col, val, out4 });
    }
    return { out32, details };
  }

  function processBlock(block64, roundKeys) {
    const ipOut = permute(block64, IP_TABLE);
    let L = ipOut.slice(0, 32);
    let R = ipOut.slice(32);
    const L0 = L, R0 = R;
    const rounds = [];

    for (let i = 0; i < 16; i++) {
      const Kobj = roundKeys[i];
      const expandedR = permute(R, E_TABLE);
      const xored = xorBits(expandedR, Kobj.bits);
      const sbox = sboxSub(xored);
      const pOut = permute(sbox.out32, P_TABLE);
      const newL = R;
      const newR = xorBits(L, pOut);
      rounds.push({
        round: i + 1,
        keyLabel: `K${Kobj.round}`,
        keyBits: Kobj.bits,
        keyHex: Kobj.hex,
        L_in: L,
        R_in: R,
        expandedR,
        xored,
        sboxDetails: sbox.details,
        sboxOut: sbox.out32,
        pOut,
        L_out: newL,
        R_out: newR
      });
      L = newL;
      R = newR;
    }

    const preOutput = R + L; // R16 || L16
    const finalBits = permute(preOutput, FP_TABLE);
    return { ipOut, L0, R0, rounds, L16: L, R16: R, preOutput, finalBits, finalHex: binToHex(finalBits) };
  }

  function renderSBoxMatrix(sboxIdx, row, col) {
    const table = S_BOXES[sboxIdx];
    let html = `<div class="sbox-matrix-wrap"><div class="small" style="margin-bottom:6px;font-weight:700;">S-Box S${sboxIdx + 1} Lookup Table — <span style="color:#dc2626;">Row ${row}</span> × <span style="color:#2563eb;">Col ${col}</span> → <span style="color:var(--accent);font-weight:800;">${table[row][col]} (${table[row][col].toString(2).padStart(4, "0")})</span></div><table class="sbox-matrix"><thead><tr><th>R\\C</th>`;
    for (let c = 0; c < 16; c++) {
      html += `<th class="${c === col ? 'hit-col' : ''}">${c}</th>`;
    }
    html += `</tr></thead><tbody>`;
    for (let r = 0; r < 4; r++) {
      html += `<tr><th class="${r === row ? 'hit-row' : ''}">${r}</th>`;
      for (let c = 0; c < 16; c++) {
        const cls = r === row && c === col ? "hit-cell" : (r === row ? "hit-row" : (c === col ? "hit-col" : ""));
        html += `<td class="${cls}">${table[r][c]}</td>`;
      }
      html += `</tr>`;
    }
    html += `</tbody></table></div>`;
    return html;
  }

  function run({ dataHex, keyHex, mode = "encrypt" }) {
    const data = validateHex64(dataHex, mode === "encrypt" ? "Plaintext" : "Ciphertext");
    const key = validateHex64(keyHex, "Key");

    const dataBits = hexToBin64(data);
    const keyBits = hexToBin64(key);
    const ks = generateRoundKeys(keyBits);
    const activeKeys = mode === "encrypt" ? ks.keys : [...ks.keys].reverse();

    const proc = processBlock(dataBits, activeKeys);
    // Round-trip verification
    const verifyKeys = mode === "encrypt" ? [...ks.keys].reverse() : ks.keys;
    const verifyProc = processBlock(proc.finalBits, verifyKeys);
    const match = verifyProc.finalHex === data;

    const r1 = proc.rounds[0];

    const steps = [
      {
        id: "des-input",
        phase: "Setup",
        shortTitle: "Hex → Bits",
        title: `Validate Input & Convert Hex to 64-Bit Binary (${mode === "encrypt" ? "Encryption" : "Decryption"})`,
        fnName: "validate_hex_64(), hex_to_bin64()",
        codeRanges: [[8, 17], mode === "encrypt" ? [91, 95] : [97, 101]],
        explainEn: "DES operates strictly on 64-bit binary blocks (16 hex characters). Both the data block and key are validated and converted to 64-bit binary strings.",
        explainAr: "خوارزمية DES بتشتغل على بلوك 64 بت بالظبط (16 حرف Hex). بنحول النص والمفتاح لـ 64 بت Binary.",
        codeExplainEn: "validate_hex_64 enforces exactly 16 valid hex digits; hex_to_bin64 zero-pads to 64 bits.",
        codeExplainAr: "الفانكشن validate_hex_64 بتتأكد إنهم 16 حرف Hex، و hex_to_bin64 بتحولهم لـ 64 بت مع إضافة أصفار على الشمال.",
        render: () => `
          <div class="kv-grid">
            <div class="kv-box accent">
              <span class="kv-k">${mode === "encrypt" ? "Plaintext (Hex)" : "Ciphertext (Hex)"}</span>
              <span class="kv-v">${data}</span>
            </div>
            <div class="kv-box">
              <span class="kv-k">Key (Hex)</span>
              <span class="kv-v">${key}</span>
            </div>
            <div class="kv-box">
              <span class="kv-k">Operation Mode</span>
              <span class="kv-v">${mode === "encrypt" ? "Encryption (K1 → K16)" : "Decryption (K16 → K1)"}</span>
            </div>
          </div>
          <div class="bit-block">${mode === "encrypt" ? "Plaintext" : "Ciphertext"} (64 bits): ${groupBits(dataBits, 8)}\nKey       (64 bits): ${groupBits(keyBits, 8)}</div>`
      },
      {
        id: "des-pc1",
        phase: "Key Schedule",
        shortTitle: "PC-1 (64→56)",
        title: "PC-1 Permutation & Split into C0, D0",
        fnName: "generate_round_keys_prof()",
        codeRanges: [[22, 23], [31, 34]],
        explainEn: "PC-1 drops the 8 parity bits (positions 8, 16, 24, 32, 40, 48, 56, 64), reducing the 64-bit key to 56 effective bits, then splits it into two 28-bit halves: C0 and D0.",
        explainAr: "جدول PC-1 بيشيل الـ 8 بتات بتوع الـ Parity فيتبقى 56 بت فعليين، وبعدين نقسمهم لنصين C0 و D0 كل واحد 28 بت.",
        codeExplainEn: "permute() applies PC1_TABLE (1-indexed via pos - 1), then slices key_56bit at index 28.",
        codeExplainAr: "permute بتعيد ترتيب البتات حسب PC1_TABLE وتقسيمهم لـ C0 (أول 28 بت) و D0 (آخر 28 بت).",
        render: () => `
          <div class="formula-box">64-bit Key  ──[ PC-1 (drop 8 parity bits) ]──▶  56 bits  ──▶  C0 (28 bits) | D0 (28 bits)</div>
          <div class="bit-block">PC-1 Out (56b): ${groupBits(ks.key56, 7)}  (Hex: ${binToHex(ks.key56)})\nC0       (28b): ${groupBits(ks.C0, 7)}  (Hex: ${binToHex(ks.C0)})\nD0       (28b): ${groupBits(ks.D0, 7)}  (Hex: ${binToHex(ks.D0)})</div>`
      },
      {
        id: "des-keys",
        phase: "Key Schedule",
        shortTitle: "K1..K16",
        title: "Generate 16 Round Keys (Shift + PC-2)",
        fnName: "circular_left_shift(), PC2_TABLE",
        codeRanges: [[6, 6], [28, 29], [36, 44]],
        explainEn: `For each round 1..16, C and D are circularly left-shifted by 1 or 2 bits (SHIFT_SCHEDULE), concatenated into 56 bits, and compressed to 48 bits via PC-2.${mode === "decrypt" ? " For Decryption, the keys are used in REVERSE order: K16 down to K1!" : ""}`,
        explainAr: mode === "decrypt"
          ? "بنولد الـ 16 مفتاح فرعي (كل واحد 48 بت) عن طريق تدوير لليسار وجدول PC-2، ولأننا في فك التشفير هنستخدمهم بالعكس من K16 لـ K1!"
          : "في كل جولة بندور C و D لليسار بـ 1 أو 2 بت حسب SHIFT_SCHEDULE، ونجمعهم ونطبق PC-2 عشان يطلع مفتاح 48 بت.",
        codeExplainEn: "Loops 16 times shifting C and D, combining C+D, and permuting with PC2_TABLE to produce 48-bit Ki.",
        codeExplainAr: "اللوب بتدور C و D وترجع مفتاح فرعي 48 بت لكل جولة من الـ 16 جولة.",
        render: () => `
          <div class="data-table-wrap">
            <table class="data-table">
              <thead><tr><th>Key</th><th>Shift</th><th>Cᵢ (28b Hex)</th><th>Dᵢ (28b Hex)</th><th>Round Key (48b Hex)</th><th>Used at Round</th></tr></thead>
              <tbody>
                ${ks.keys.map((k, idx) => {
                  const usedAt = mode === "encrypt" ? idx + 1 : 16 - idx;
                  return `<tr class="${usedAt === 1 ? 'row-highlight' : ''}">
                    <td class="mono"><strong>K${k.round}</strong></td>
                    <td class="mono">${k.shift}</td>
                    <td class="mono">${binToHex(k.C)}</td>
                    <td class="mono">${binToHex(k.D)}</td>
                    <td class="mono">${k.hex}</td>
                    <td class="mono">Round ${usedAt}</td>
                  </tr>`;
                }).join("")}
              </tbody>
            </table>
          </div>`
      },
      {
        id: "des-ip",
        phase: "Feistel Network",
        shortTitle: "IP & Split",
        title: "Initial Permutation (IP) & Split into L0, R0",
        fnName: "des_process_block_prof()",
        codeRanges: [[66, 69]],
        explainEn: "The 64-bit input block is rearranged using the IP table and split into two 32-bit halves: Left (L0) and Right (R0).",
        explainAr: "التبديل الابتدائي IP بيعيد ترتيب الـ 64 بت، وبعدين بنقسمهم لنصين L0 (شمال 32 بت) و R0 (يمين 32 بت).",
        codeExplainEn: "Calls permute(block_64bit, IP_TABLE) and slices at index 32 to get L and R.",
        codeExplainAr: "تطبيق جدول IP وتقسيم البلوك لنصين 32 بت.",
        render: () => `
          <div class="bit-block">IP Out (64b): ${groupBits(proc.ipOut, 8)}  (Hex: ${binToHex(proc.ipOut)})\nL0     (32b): ${groupBits(proc.L0, 8)}  (Hex: ${binToHex(proc.L0)})\nR0     (32b): ${groupBits(proc.R0, 8)}  (Hex: ${binToHex(proc.R0)})</div>`
      },
      {
        id: "des-f-func",
        phase: "Round 1 Detail",
        shortTitle: "F(R0, K1)",
        title: `Round Function F(R₀, ${r1.keyLabel}): Expansion → XOR → S-Boxes → P-Box`,
        fnName: "des_round_function_prof()",
        codeRanges: [[59, 64]],
        explainEn: "Use the round selector below to inspect the exact Expansion E(R), XOR with Ki, S-Box compression, and P-Box permutation for ANY of the 16 rounds!",
        explainAr: "دالة Feistel F بتكبر R من 32 لـ 48 بت بجدول E، وتعمل XOR مع المفتاح، وتدخل الناتج على الـ S-Boxes (تضغطه لـ 32 بت)، وبعدين ترتبه بجدول P. تقدر تختار أي جولة تشوفها بالتفصيل!",
        codeExplainEn: "Runs the 4 stages of the Feistel function: E_TABLE -> xor_bits -> sbox_substitution_prof -> P_TABLE.",
        codeExplainAr: "الأربع خطوات الأساسية لدالة الجولة: توسعة E، XOR، S-Boxes، ثم P-Box.",
        render: (uiState) => {
          const idx = Math.max(0, Math.min(15, uiState.desRoundIdx || 0));
          const rd = proc.rounds[idx];
          return `
            <div class="inspector-bar">
              <label>Inspect Round:
                <select data-des-round-select>
                  ${proc.rounds.map((rr, i) => `<option value="${i}" ${i === idx ? 'selected' : ''}>Round ${rr.round} (${rr.keyLabel} = ${rr.keyHex})</option>`).join("")}
                </select>
              </label>
              <span class="mono small muted">F(R${idx}, ${rd.keyLabel}) → ${binToHex(rd.pOut)}</span>
            </div>
            <div class="bit-block">1. Input R${idx}        (32b): ${groupBits(rd.R_in, 4)}  (Hex: ${binToHex(rd.R_in)})
2. Expansion E(R${idx}) (48b): ${groupBits(rd.expandedR, 6)}  (Hex: ${binToHex(rd.expandedR)})
3. Round Key ${rd.keyLabel}    (48b): ${groupBits(rd.keyBits, 6)}  (Hex: ${rd.keyHex})
4. E(R${idx}) ⊕ ${rd.keyLabel}     (48b): ${groupBits(rd.xored, 6)}  (Hex: ${binToHex(rd.xored)})
5. S-Box Out       (32b): ${groupBits(rd.sboxOut, 4)}  (Hex: ${binToHex(rd.sboxOut)})
6. P-Box Out F     (32b): ${groupBits(rd.pOut, 4)}  (Hex: ${binToHex(rd.pOut)})</div>
            <div class="formula-box">L${rd.round} = R${idx} = ${binToHex(rd.L_out)}   |   R${rd.round} = L${idx} ⊕ F = ${binToHex(rd.L_in)} ⊕ ${binToHex(rd.pOut)} = ${binToHex(rd.R_out)}</div>`;
        }
      },
      {
        id: "des-sbox",
        phase: "Round 1 Detail",
        shortTitle: "S-Boxes",
        title: "Interactive S-Box Substitution (48 bits → 32 bits)",
        fnName: "sbox_substitution_prof()",
        codeRanges: [[46, 57]],
        explainEn: "Click any S-Box card (S1–S8) below to highlight its exact lookup table! Outer 2 bits (red) select the row (0–3); inner 4 bits (blue) select the column (0–15).",
        explainAr: "اضغط على أي S-Box (من S1 لـ S8) عشان تشوف الجدول بتاعه متلون! أول وآخر بت (أحمر) بيحددوا الصف، والـ 4 بت اللي في النص (أزرق) بيحددوا العمود.",
        codeExplainEn: "Splits the 48-bit XOR result into eight 6-bit chunks, extracts row (first+last) and col (middle 4), looks up S_BOXES[i][row][col].",
        codeExplainAr: "الفانكشن بتقسم الـ 48 بت لـ 8 مجموعات كل واحدة 6 بت، وتجيب الصف من group[0]+group[5] والعمود من group[1:5] وتحول القيمة لـ 4 بت.",
        render: (uiState) => {
          const rIdx = Math.max(0, Math.min(15, uiState.desRoundIdx || 0));
          const sIdx = Math.max(0, Math.min(7, uiState.desSboxIdx || 0));
          const rd = proc.rounds[rIdx];
          const active = rd.sboxDetails[sIdx];
          return `
            <div class="inspector-bar">
              <label>Round:
                <select data-des-round-select>
                  ${proc.rounds.map((rr, i) => `<option value="${i}" ${i === rIdx ? 'selected' : ''}>Round ${rr.round} (${rr.keyLabel})</option>`).join("")}
                </select>
              </label>
              <span class="small muted">Click an S-Box card to view its 4×16 matrix</span>
            </div>
            <div class="sbox-grid">
              ${rd.sboxDetails.map((d, i) => `
                <button type="button" class="sbox-card ${i === sIdx ? 'selected' : ''}" data-des-sbox-select="${i}" style="text-align:left;">
                  <div class="sbox-card-head">
                    <span>S${d.box}</span>
                    <span class="mono" style="color:var(--accent);">→ ${d.val} (${d.out4})</span>
                  </div>
                  <div class="sbox-bits">
                    <span class="bit-outer">${d.group[0]}</span><span class="bit-inner">${d.group.slice(1, 5)}</span><span class="bit-outer">${d.group[5]}</span>
                  </div>
                  <div class="small muted mono">row=${d.rowBits}(${d.row}) col=${d.colBits}(${d.col})</div>
                </button>`).join("")}
            </div>
            ${renderSBoxMatrix(sIdx, active.row, active.col)}`;
        }
      },
      {
        id: "des-rounds",
        phase: "Feistel Network",
        shortTitle: "16 Rounds",
        title: "All 16 Feistel Rounds Trace (Lᵢ, Rᵢ)",
        fnName: "des_process_block_prof() loop",
        codeRanges: [[71, 76]],
        explainEn: "Each round swaps the halves and XORs the old left half with F(R, K): L_i = R_{i-1} and R_i = L_{i-1} XOR F(R_{i-1}, K_i). Because of this structure, decryption uses the exact same loop with reversed keys!",
        explainAr: "في كل جولة بنبدل النصين ونعمل XOR: الـ L الجديدة هي R القديمة، والـ R الجديدة هي L القديمة XOR ناتج F. وده سبب إن فك التشفير بيتم بنفس اللوب بالعكس!",
        codeExplainEn: "The 16-iteration Feistel loop calls des_round_function_prof(R, Ki) and updates L, R.",
        codeExplainAr: "اللوب بتكرر عملية Feistel 16 مرة متتالية باستخدام المفاتيح K1..K16 (أو K16..K1 في فك التشفير).",
        render: () => `
          <div class="data-table-wrap">
            <table class="data-table">
              <thead><tr><th>Round</th><th>Key Used</th><th>F(R, K) Hex</th><th>Lᵢ (Hex)</th><th>Rᵢ (Hex)</th></tr></thead>
              <tbody>
                <tr class="row-highlight"><td class="mono">Init</td><td class="mono">—</td><td class="mono">—</td><td class="mono">${binToHex(proc.L0)}</td><td class="mono">${binToHex(proc.R0)}</td></tr>
                ${proc.rounds.map(r => `
                  <tr class="${r.round === 16 ? 'row-highlight' : ''}">
                    <td class="mono">Round ${r.round}</td>
                    <td class="mono">${r.keyLabel} (${r.keyHex})</td>
                    <td class="mono">${binToHex(r.pOut)}</td>
                    <td class="mono">${binToHex(r.L_out)}</td>
                    <td class="mono">${binToHex(r.R_out)}</td>
                  </tr>`).join("")}
              </tbody>
            </table>
          </div>`
      },
      {
        id: "des-final",
        phase: "Finalization",
        shortTitle: "Swap & FP",
        title: "Final 32-Bit Swap (R16 || L16) & Inverse Permutation (FP / IP⁻¹)",
        fnName: "FP_TABLE, bin64_to_hex()",
        codeRanges: [[19, 20], [78, 80]],
        explainEn: `After Round 16, swap the halves to form R16 || L16 (essential so encryption and decryption remain symmetric), then apply FP (inverse of IP) to produce the final 64-bit ${mode === "encrypt" ? "Ciphertext" : "Plaintext"}.`,
        explainAr: "بعد الجولة 16 بنعمل Swap أخير R16 || L16 (مهم جداً عشان الفك يشتغل صح)، وبعدين نطبق جدول FP (عكس IP) عشان يطلع الناتج النهائي.",
        codeExplainEn: "Concatenates R + L, applies FP_TABLE via permute(), and formats the 64-bit result as 16 hex chars.",
        codeExplainAr: "عكس L و R ثم تطبيق FP_TABLE وتحويل الناتج لـ 16 حرف Hex.",
        render: () => `
          <div class="bit-block">L16             (32b): ${groupBits(proc.L16, 8)}  (Hex: ${binToHex(proc.L16)})
R16             (32b): ${groupBits(proc.R16, 8)}  (Hex: ${binToHex(proc.R16)})
Swap R16 || L16 (64b): ${groupBits(proc.preOutput, 8)}  (Hex: ${binToHex(proc.preOutput)})
Final Out IP⁻¹  (64b): ${groupBits(proc.finalBits, 8)}  (Hex: ${proc.finalHex})</div>
          <div class="kv-grid">
            <div class="kv-box accent">
              <span class="kv-k">${mode === "encrypt" ? "Final Ciphertext (Hex)" : "Final Plaintext (Hex)"}</span>
              <span class="kv-v" style="font-size:18px;">${proc.finalHex}</span>
            </div>
            <div class="kv-box" style="background:${match ? 'var(--ok-soft)' : 'var(--err-soft)'}; border-color:${match ? 'var(--ok)' : 'var(--err)'};">
              <span class="kv-k" style="color:${match ? 'var(--ok)' : 'var(--err)'};">Round-Trip Verification</span>
              <span class="kv-v">${verifyProc.finalHex} (${match ? 'MATCH ✓' : 'FAIL ✕'})</span>
              <span class="muted small">${mode === "encrypt" ? "Decrypted back with K16..K1" : "Encrypted back with K1..K16"}</span>
            </div>
          </div>`
      }
    ];

    return {
      summary: [
        { label: mode === "encrypt" ? "Plaintext" : "Ciphertext", value: data, sub: "16 hex (64 bits)" },
        { label: "Key", value: key, sub: "56 effective bits" },
        { label: "Mode", value: mode === "encrypt" ? "Encrypt" : "Decrypt", sub: mode === "encrypt" ? "K1 → K16" : "K16 → K1" },
        { label: mode === "encrypt" ? "Ciphertext" : "Plaintext", value: proc.finalHex, sub: "Output (IP⁻¹)", highlight: true },
        { label: "Verify Check", value: match ? "MATCH ✓" : "FAIL ✕", sub: verifyProc.finalHex }
      ],
      data: { data, key, mode, outputHex: proc.finalHex, verifyHex: verifyProc.finalHex, match },
      steps
    };
  }

  return { run, validateHex64, S_BOXES };
})();
