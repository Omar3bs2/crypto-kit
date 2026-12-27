/* =====================================================================
   SHA-1 Engine — Exact Steps 1-12 matching sha1_step_by_step.py
   Supports multi-chunk messages, ASCII validation, full 80-round
   inspection, and live Integrity Verification comparison.
   ===================================================================== */

window.SHA1_ENGINE = (function () {
  const K = new Uint32Array(80);
  for (let t = 0; t < 80; t++) {
    K[t] = t < 20 ? 0x5A827999 : t < 40 ? 0x6ED9EBA1 : t < 60 ? 0x8F1BBCDC : 0xCA62C1D6;
  }
  const H0 = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];

  function toBin(x, bits = 32) {
    return (x >>> 0).toString(2).padStart(bits, "0");
  }
  function toHex(x, digits = 8) {
    return (x >>> 0).toString(16).padStart(digits, "0");
  }
  function rol(x, n) {
    const u = x >>> 0;
    return (((u << n) | (u >>> (32 - n))) >>> 0);
  }
  function fFunc(t, B, C, D) {
    B >>>= 0; C >>>= 0; D >>>= 0;
    if (t < 20) return ((B & C) | ((~B >>> 0) & D)) >>> 0;
    if (t < 40) return (B ^ C ^ D) >>> 0;
    if (t < 60) return ((B & C) | (B & D) | (C & D)) >>> 0;
    return (B ^ C ^ D) >>> 0;
  }
  function fName(t) {
    if (t < 20) return "(!B AND D) OR (B AND C)";
    if (t < 40) return "B XOR C XOR D";
    if (t < 60) return "(B AND C) OR (B AND D) OR (C AND D)";
    return "B XOR C XOR D";
  }

  function escapeHtml(s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  function computeHashOnly(message) {
    let msgBits = "";
    for (let i = 0; i < message.length; i++) {
      msgBits += message.charCodeAt(i).toString(2).padStart(8, "0");
    }
    let padded = msgBits + "1";
    const zeros = (448 - (padded.length % 512) + 512) % 512;
    padded += "0".repeat(zeros);
    padded += BigInt(msgBits.length).toString(2).padStart(64, "0");

    const h = [...H0];
    for (let c = 0; c < padded.length; c += 512) {
      const chunk = padded.slice(c, c + 512);
      const w = new Array(80);
      for (let i = 0; i < 16; i++) w[i] = parseInt(chunk.slice(i * 32, (i + 1) * 32), 2) >>> 0;
      for (let i = 16; i < 80; i++) w[i] = rol((w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]) >>> 0, 1);
      let [A, B, C, D, E] = h;
      for (let t = 0; t < 80; t++) {
        const temp = (rol(A, 5) + fFunc(t, B, C, D) + E + K[t] + w[t]) >>> 0;
        E = D; D = C; C = rol(B, 30); B = A; A = temp;
      }
      h[0] = (h[0] + A) >>> 0;
      h[1] = (h[1] + B) >>> 0;
      h[2] = (h[2] + C) >>> 0;
      h[3] = (h[3] + D) >>> 0;
      h[4] = (h[4] + E) >>> 0;
    }
    return h.map(x => toHex(x)).join("");
  }

  function hexBitDiff(h1, h2) {
    let diff = 0;
    for (let i = 0; i < h1.length; i++) {
      let x = parseInt(h1[i], 16) ^ parseInt(h2[i], 16);
      while (x) { diff += x & 1; x >>= 1; }
    }
    return diff;
  }

  function run(message) {
    const msg = String(message ?? "");
    const bad = [...new Set([...msg].filter(c => c.charCodeAt(0) > 127))].sort();
    if (bad.length > 0) {
      throw new Error(`Error: unsupported non-ASCII character(s): ${bad.join(" ")}. Use English letters, digits and symbols only.`);
    }

    const chars = [...msg];
    const msgBits = chars.map(c => c.charCodeAt(0).toString(2).padStart(8, "0")).join("");
    const withOne = msgBits + "1";
    const zeros = (448 - (withOne.length % 512) + 512) % 512;
    const withZeros = withOne + "0".repeat(zeros);
    const length64 = BigInt(msgBits.length).toString(2).padStart(64, "0");
    const padded = withZeros + length64;

    const chunks = [];
    for (let i = 0; i < padded.length; i += 512) {
      chunks.push(padded.slice(i, i + 512));
    }

    const allWords = chunks.map(ch => {
      const w = [];
      for (let i = 0; i < 512; i += 32) {
        w.push(parseInt(ch.slice(i, i + 32), 2) >>> 0);
      }
      return w;
    });

    const extendedChunks = allWords.map(words => {
      const w = [...words];
      for (let i = 16; i < 80; i++) {
        w.push(rol((w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]) >>> 0, 1));
      }
      return w;
    });

    const h = [...H0];
    const chunkTraces = [];
    for (let ci = 0; ci < extendedChunks.length; ci++) {
      const w = extendedChunks[ci];
      const hBefore = [...h];
      let [A, B, C, D, E] = h;
      const rounds = [];
      for (let t = 0; t < 80; t++) {
        const F = fFunc(t, B, C, D);
        const a5 = rol(A, 5);
        const notB = (~B) >>> 0;
        const notBandD = (notB & D) >>> 0;
        const BandC = (B & C) >>> 0;
        const s1 = a5 + F;
        const s2 = s1 + E;
        const s3 = s2 + K[t];
        const s4 = s3 + w[t];
        const temp = s4 >>> 0;
        const roundRec = {
          t, w: w[t], K: K[t],
          A_in: A, B_in: B, C_in: C, D_in: D, E_in: E,
          notB, notBandD, BandC,
          F, fLabel: fName(t), a5, s1, s2, s3, s4, temp
        };
        A = temp;
        const oldB = roundRec.B_in;
        B = roundRec.A_in;
        C = rol(oldB, 30);
        D = roundRec.C_in;
        E = roundRec.D_in;
        roundRec.A_out = A; roundRec.B_out = B; roundRec.C_out = C; roundRec.D_out = D; roundRec.E_out = E;
        rounds.push(roundRec);
      }
      h[0] = (h[0] + A) >>> 0;
      h[1] = (h[1] + B) >>> 0;
      h[2] = (h[2] + C) >>> 0;
      h[3] = (h[3] + D) >>> 0;
      h[4] = (h[4] + E) >>> 0;
      chunkTraces.push({ ci, hBefore, finalVars: [A, B, C, D, E], hAfter: [...h], rounds });
    }

    const digest = h.map(x => toHex(x)).join("");

    // Word 16 expansion trace for chunk 0
    const w0 = extendedChunks[0];
    const w16x = (w0[13] ^ w0[8]) >>> 0;
    const w16xy = (w16x ^ w0[2]) >>> 0;
    const w16z = (w16xy ^ w0[0]) >>> 0;
    const w16rot = rol(w16z, 1);

    const lastChunk = chunkTraces[chunkTraces.length - 1];

    const steps = [
      {
        id: "sha1-s1",
        phase: "Preprocessing",
        shortTitle: "1. Letters",
        title: "Step 1: Split Message into Individual Characters",
        fnName: "for ch in message:",
        codeRanges: [[50, 59]],
        explainEn: `Read each character of the input message "${msg}" (length = ${chars.length} characters). Only ASCII characters (0–127) are accepted, matching the Python script.`,
        explainAr: "بنقسم الرسالة لحروف منفصلة، وبنتأكد إن كل الحروف ASCII إنجليزي أو أرقام أو رموز (زي ما في كود المعيدة).",
        codeExplainEn: "Rejects any character with ord(c) > 127, initializes h = list(H0), and iterates over each letter.",
        codeExplainAr: "بيتحقق إن مفيش حروف غير ASCII وبعدين يطبع كل حرف لوحده.",
        render: () => `
          <div class="formula-box">Input Text: "${escapeHtml(msg)}"   (${chars.length} character${chars.length === 1 ? "" : "s"})</div>
          <div class="char-grid">
            ${chars.length ? chars.map((c, i) => `
              <div class="char-chip">
                <span class="muted small">#${i}</span>
                <span class="ch-glyph">${c === " " ? "␣" : escapeHtml(c)}</span>
              </div>`).join("") : `<span class="muted small">(empty string — valid SHA-1 input!)</span>`}
          </div>`
      },
      {
        id: "sha1-s2",
        phase: "Preprocessing",
        shortTitle: "2. ASCII",
        title: "Step 2: Convert Each Character to ASCII Code",
        fnName: "ord(ch)",
        codeRanges: [[61, 63]],
        explainEn: "Convert every character into its decimal ASCII integer using ord(ch).",
        explainAr: "تحويل كل حرف للرقم العشري المقابل ليه في جدول ASCII باستخدام ord(ch).",
        codeExplainEn: "Loops through message and prints ord(ch) for each character.",
        codeExplainAr: "كل حرف بيتحول لرقمه في جدول الـ ASCII.",
        render: () => `
          <div class="char-grid">
            ${chars.length ? chars.map(c => `
              <div class="char-chip">
                <span class="ch-glyph">${c === " " ? "␣" : escapeHtml(c)}</span>
                <span class="ch-ascii">ASCII: ${c.charCodeAt(0)}</span>
              </div>`).join("") : `<span class="muted small">(empty string)</span>`}
          </div>`
      },
      {
        id: "sha1-s3",
        phase: "Preprocessing",
        shortTitle: "3. Binary",
        title: "Step 3: Convert ASCII Values to 8-Bit Binary",
        fnName: "to_bin(ord(ch), 8)",
        codeRanges: [[15, 16], [65, 67]],
        explainEn: "Each ASCII integer is formatted as an exact 8-bit binary byte (leading zeros preserved).",
        explainAr: "تحويل كل رقم ASCII لـ 8 بت Binary بالظبط (بنزود أصفار على الشمال عشان يكمل 8 بت).",
        codeExplainEn: "to_bin(ord(ch), 8) zero-pads each byte to width 8.",
        codeExplainAr: "الدالة to_bin بتطبع الرقم بالنظام الثنائي في 8 بت.",
        render: () => `
          <div class="char-grid">
            ${chars.length ? chars.map(c => `
              <div class="char-chip">
                <span class="ch-glyph">${c === " " ? "␣" : escapeHtml(c)}</span>
                <span class="ch-ascii">${c.charCodeAt(0)}</span>
                <span class="ch-bin">${c.charCodeAt(0).toString(2).padStart(8, "0")}</span>
              </div>`).join("") : `<span class="muted small">(empty string)</span>`}
          </div>`
      },
      {
        id: "sha1-s4",
        phase: "Padding",
        shortTitle: "4. Concat",
        title: "Step 4: Concatenate Binary Message",
        fnName: "message_bits",
        codeRanges: [[69, 71]],
        explainEn: `Join all 8-bit bytes into a single bit string of length ${msgBits.length} bits (${chars.length} × 8).`,
        explainAr: "بنلزق كل الـ 8 بتات جنب بعض عشان نكون رسالة ثنائية واحدة.",
        codeExplainEn: "Joins format(ord(c), '08b') for every character and measures len(message_bits).",
        codeExplainAr: "تجميع كل الـ binary bytes في string واحد وحساب طوله بالبت.",
        render: () => `
          <div class="formula-box">Message length = ${chars.length} × 8 = ${msgBits.length} bits</div>
          <div class="bit-block"><span class="bit-seg-msg">${msgBits || "(empty)"}</span></div>`
      },
      {
        id: "sha1-s5",
        phase: "Padding",
        shortTitle: "5. Append '1'",
        title: 'Step 5: Append Single Bit "1"',
        fnName: 'padded = message_bits + "1"',
        codeRanges: [[73, 75]],
        explainEn: 'Always append a single "1" bit immediately after the message to mark where the real data ends and padding begins.',
        explainAr: "لازم نضيف بت '1' واحدة بعد نهاية الرسالة عشان نفرق بين الرسالة الأصلية والأصفار اللي هتتضاف بعدها.",
        codeExplainEn: "Concatenates '1' to message_bits, increasing total length by 1 bit.",
        codeExplainAr: "إضافة الرقم '1' في آخر البتات.",
        render: () => `
          <div class="formula-box">Length = ${msgBits.length} + 1 = ${withOne.length} bits</div>
          <div class="bit-block"><span class="bit-seg-msg">${msgBits}</span><span class="bit-seg-one">1</span></div>`
      },
      {
        id: "sha1-s6",
        phase: "Padding",
        shortTitle: "6. Zeros",
        title: `Step 6: Append ${zeros} Zeros (Length ≡ 448 mod 512)`,
        fnName: "zeros = (448 - len(padded)) % 512",
        codeRanges: [[77, 80]],
        explainEn: `Pad with ${zeros} zero bits so the message length leaves 64 bits free at the end of the final 512-bit chunk (448 + 64 = 512).`,
        explainAr: `بنضيف ${zeros} صفر عشان الطول يبقى 448 mod 512 ونسيب مكان 64 بت في الآخر لطول الرسالة الأصلي.`,
        codeExplainEn: "Computes (448 - len(padded)) % 512 (note: Python % is always non-negative) and appends that many '0's.",
        codeExplainAr: "حساب عدد الأصفار المطلوبة عشان نوصل لـ 448 mod 512 وإضافتهم.",
        render: () => `
          <div class="formula-box">zeros = (448 − ${withOne.length}) mod 512 = ${zeros}   →   New Length = ${withZeros.length} bits</div>
          <div class="bit-block"><span class="bit-seg-msg">${msgBits}</span><span class="bit-seg-one">1</span><span class="bit-seg-zero">${"0".repeat(zeros)}</span></div>`
      },
      {
        id: "sha1-s7",
        phase: "Padding",
        shortTitle: "7. 64-bit Len",
        title: `Step 7: Append Original Length (${msgBits.length}) in 64 Bits`,
        fnName: "length_64 = format(len(message_bits), '064b')",
        codeRanges: [[82, 85]],
        explainEn: `Encode the ORIGINAL message bit length (${msgBits.length}) as a 64-bit big-endian integer and append it. Total length is now ${padded.length} bits (${chunks.length} × 512-bit chunk${chunks.length > 1 ? "s" : ""}).`,
        explainAr: `بنحول طول الرسالة الأصلي بالبت (${msgBits.length}) لـ 64 بت ونضيفه في الآخر. كده المجموع يقبل القسمة على 512 بالظبط!`,
        codeExplainEn: "Formats len(message_bits) into 64 bits and concatenates it, completing Merkle-Damgard padding.",
        codeExplainAr: "تخزين طول الرسالة الأصلي في آخر 64 بت عشان نقفل الـ chunk على 512 بت.",
        render: () => `
          <div class="formula-box">Original Length = ${msgBits.length}  →  Total = ${padded.length} bits = ${chunks.length} chunk(s) of 512 bits</div>
          <div class="bit-block"><span class="bit-seg-msg">${msgBits}</span><span class="bit-seg-one">1</span><span class="bit-seg-zero">${"0".repeat(zeros)}</span><span class="bit-seg-len">${length64}</span></div>
          <p class="small muted">Legend: <span class="bit-seg-msg">Message (${msgBits.length}b)</span> · <span class="bit-seg-one">Marker '1' (1b)</span> · <span class="bit-seg-zero">Zero pad (${zeros}b)</span> · <span class="bit-seg-len">Original length (64b)</span></p>`
      },
      {
        id: "sha1-s8",
        phase: "Message Schedule",
        shortTitle: "8. 16 Words",
        title: "Step 8: Split 512-Bit Chunk(s) into 16 Words (32 bits each)",
        fnName: "chunks & 16 words",
        codeRanges: [[87, 92]],
        explainEn: "Each 512-bit chunk is divided into sixteen 32-bit words W[0] through W[15] (16 × 32 = 512 bits).",
        explainAr: "بنقسم كل Chunk (512 بت) لـ 16 كلمة W0..W15، كل كلمة حجمها 32 بت.",
        codeExplainEn: "Slices padded into 512-bit chunks, then parses each 32-bit slice as an unsigned integer.",
        codeExplainAr: "تقسيم الـ 512 بت لـ 16 كلمة كل واحدة 32 بت.",
        render: () => `
          <div class="data-table-wrap">
            <table class="data-table">
              <thead><tr><th>Word</th><th>Binary (32 bits)</th><th>Hex</th></tr></thead>
              <tbody>
                ${allWords[0].map((w, i) => `
                  <tr>
                    <td class="mono"><strong>W[${i}]</strong></td>
                    <td class="mono small">${toBin(w)}</td>
                    <td class="mono">${toHex(w)}</td>
                  </tr>`).join("")}
              </tbody>
            </table>
          </div>`
      },
      {
        id: "sha1-s9",
        phase: "Message Schedule",
        shortTitle: "9. 80 Words",
        title: "Step 9: Extend 16 Words into 80 Words",
        fnName: "rol(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1)",
        codeRanges: [[19, 20], [94, 105]],
        explainEn: "Expand W[16..79] using XOR of 4 earlier words followed by a 1-bit circular left rotate. Detailed breakdown for W[16] is shown first, just like the Python script!",
        explainAr: "بنوسع الـ 16 كلمة لـ 80 كلمة عشان كل جولة تستخدم كلمة مختلفة. بنعمل XOR لـ 4 كلمات سابقة وبعدين تدوير لليسار بـ 1 بت (ROL1).",
        codeExplainEn: "Calculates W[16] step-by-step first for teaching clarity, then loops i = 16..79 to generate all 80 words.",
        codeExplainAr: "نفس المعادلة الموجودة في الكود: حساب W[16] بالتفصيل الأول وبعدين باقي الكلمات لحد W[79].",
        render: () => `
          <div class="formula-box">W(i) = LEFTROTATE1( W(i−3) ⊕ W(i−8) ⊕ W(i−14) ⊕ W(i−16) )</div>
          <div class="bit-block nowrap">W[13]                     : ${toBin(w0[13])}  (${toHex(w0[13])})
W[8]                      : ${toBin(w0[8])}  (${toHex(w0[8])})
W[13] ⊕ W[8]              : ${toBin(w16x)}  (${toHex(w16x)})
W[2]                      : ${toBin(w0[2])}  (${toHex(w0[2])})
(W[13] ⊕ W[8]) ⊕ W[2]     : ${toBin(w16xy)}  (${toHex(w16xy)})
W[0]                      : ${toBin(w0[0])}  (${toHex(w0[0])})
Before Rotate (z)         : ${toBin(w16z)}  (${toHex(w16z)})
Left Rotate 1  →  W[16]   : ${toBin(w16rot)}  (${toHex(w16rot)})</div>
          <div class="data-table-wrap">
            <table class="data-table">
              <thead><tr><th>Word</th><th>Binary (32 bits)</th><th>Hex</th></tr></thead>
              <tbody>
                ${w0.map((w, i) => `
                  <tr class="${i === 16 ? 'row-highlight' : ''}">
                    <td class="mono">W[${i}]${i === 16 ? " ★" : ""}</td>
                    <td class="mono small">${toBin(w)}</td>
                    <td class="mono">${toHex(w)}</td>
                  </tr>`).join("")}
              </tbody>
            </table>
          </div>`
      },
      {
        id: "sha1-s10",
        phase: "Compression",
        shortTitle: "10. Init H0",
        title: "Step 10: Initialize A, B, C, D, E from H0",
        fnName: "H0 = [0x67452301, ...]",
        codeRanges: [[10, 12], [107, 109]],
        explainEn: "Load the 5 fixed 32-bit initial SHA-1 state registers (h0..h4) into working variables A, B, C, D, E.",
        explainAr: "بنملى المتغيرات A, B, C, D, E بالقيم الثابتة الابتدائية h0..h4 (ودول constants ثابتين في معيار SHA-1).",
        codeExplainEn: "Copies initial constants H0 into working registers A, B, C, D, E.",
        codeExplainAr: "تهيئة المتغيرات الخمسة من المصفوفة H0.",
        render: () => `
          <div class="reg-grid">
            ${["A", "B", "C", "D", "E"].map((name, i) => `
              <div class="reg-card">
                <span class="reg-name">${name} = h${i}</span>
                <span class="reg-hex">0x${toHex(H0[i]).toUpperCase()}</span>
                <span class="reg-bin">${toBin(H0[i])}</span>
              </div>`).join("")}
          </div>
          <div class="kv-grid">
            <div class="kv-box"><span class="kv-k">K (t = 0..19)</span><span class="kv-v">0x5A827999</span></div>
            <div class="kv-box"><span class="kv-k">K (t = 20..39)</span><span class="kv-v">0x6ED9EBA1</span></div>
            <div class="kv-box"><span class="kv-k">K (t = 40..59)</span><span class="kv-v">0x8F1BBCDC</span></div>
            <div class="kv-box"><span class="kv-k">K (t = 60..79)</span><span class="kv-v">0xCA62C1D6</span></div>
          </div>`
      },
      {
        id: "sha1-s11",
        phase: "Compression",
        shortTitle: "11. 80 Rounds",
        title: "Step 11: The 80 Compression Rounds",
        fnName: "f_func(), rol(), add_mod()",
        codeRanges: [[23, 36], [111, 124]],
        explainEn: "Run 80 rounds across 4 phases (20 rounds each) using different f(t, B, C, D) and constant K[t]. Use the selector below to inspect ANY round t = 0..79 in full binary detail!",
        explainAr: "أهم خطوة: 80 جولة متقسمين 4 مجموعات (كل 20 جولة ليهم دالة منطقية f وثابت K مختلف). اختار أي جولة من 0 لـ 79 عشان تشوف حساباتها بالـ Binary!",
        codeExplainEn: "Computes F = f_func(t, B, C, D), a5 = rol(A, 5), temp = (a5 + F + E + K[t] + w[t]) & MASK, then rotates A..E.",
        codeExplainAr: "في كل جولة بنحسب F و A lrot 5 ونجمعهم على E و K و W[t] مع قص الناتج عند 32 بت، وبعدين نعمل شيفت للمتغيرات.",
        render: (uiState) => {
          const ci = Math.min(chunkTraces.length - 1, uiState.sha1ChunkIdx || 0);
          const t = Math.max(0, Math.min(79, uiState.sha1RoundIdx || 0));
          const ch = chunkTraces[ci];
          const r = ch.rounds[t];
          return `
            <div class="inspector-bar">
              <div style="display:flex;gap:12px;flex-wrap:wrap;align-items:center;">
                ${chunkTraces.length > 1 ? `
                  <label>Chunk:
                    <select data-sha1-chunk-select>
                      ${chunkTraces.map(c => `<option value="${c.ci}" ${c.ci === ci ? 'selected' : ''}>Chunk ${c.ci}</option>`).join("")}
                    </select>
                  </label>` : ""}
                <label>Inspect Round t:
                  <select data-sha1-round-select>
                    ${ch.rounds.map(rr => `<option value="${rr.t}" ${rr.t === t ? 'selected' : ''}>t = ${rr.t} (K=0x${toHex(rr.K).toUpperCase()})</option>`).join("")}
                  </select>
                </label>
              </div>
              <span class="mono small muted">F = ${r.fLabel}</span>
            </div>
            <div class="bit-block nowrap">--- Chunk ${ci}, Round t = ${t} ---
B                          : ${toBin(r.B_in)}  (${toHex(r.B_in)})
C                          : ${toBin(r.C_in)}  (${toHex(r.C_in)})
D                          : ${toBin(r.D_in)}  (${toHex(r.D_in)})
E                          : ${toBin(r.E_in)}  (${toHex(r.E_in)})
${t < 20 ? `!B AND D                   : ${toBin(r.notBandD)}  (${toHex(r.notBandD)})
B AND C                    : ${toBin(r.BandC)}  (${toHex(r.BandC)})\n` : ""}F = ${r.fLabel.padEnd(23)}: ${toBin(r.F)}  (${toHex(r.F)})
K[${String(t).padStart(2, " ")}]                      : ${toBin(r.K)}  (${toHex(r.K)})
A lrot 5                   : ${toBin(r.a5)}  (${toHex(r.a5)})
W[${String(t).padStart(2, " ")}]                      : ${toBin(r.w)}  (${toHex(r.w)})
(A lrot 5)+F+E+K+W (full)  : ${r.s4.toString(2).padStart(32, "0")}
temp (truncated 32 bits)   : ${toBin(r.temp)}  (${toHex(r.temp)})

Shift: A=temp(${toHex(r.A_out)}), B=old A(${toHex(r.B_out)}), C=B lrot 30(${toHex(r.C_out)}), D=old C(${toHex(r.D_out)}), E=old D(${toHex(r.E_out)})</div>
            <div class="data-table-wrap" style="max-height:240px;">
              <table class="data-table">
                <thead><tr><th>Round t</th><th>W[t] Hex</th><th>temp Hex</th><th>A out</th><th>B out</th><th>C out</th></tr></thead>
                <tbody>
                  ${ch.rounds.map(rr => `
                    <tr class="${rr.t === t ? 'row-highlight' : ''}" data-sha1-round-row="${rr.t}" style="cursor:pointer;">
                      <td class="mono">t = ${rr.t}</td>
                      <td class="mono">${toHex(rr.w)}</td>
                      <td class="mono">${toHex(rr.temp)}</td>
                      <td class="mono">${toHex(rr.A_out)}</td>
                      <td class="mono">${toHex(rr.B_out)}</td>
                      <td class="mono">${toHex(rr.C_out)}</td>
                    </tr>`).join("")}
                </tbody>
              </table>
            </div>`;
        }
      },
      {
        id: "sha1-s12",
        phase: "Finalization",
        shortTitle: "12. Add & Digest",
        title: "Step 12: Add Results to h0..h4 & Output Final 160-Bit Digest",
        fnName: "h[idx] = (h[idx] + var) & MASK",
        codeRanges: [[126, 134]],
        explainEn: "Add the final A, B, C, D, E values into h0..h4 modulo 2^32, then concatenate h0..h4 as 40 hexadecimal characters (160 bits). Remember: SHA-1 has NO decryption!",
        explainAr: "بنجمع النواتج A..E على h0..h4 (mod 2^32)، ونلزقهم جنب بعض يطلع الـ Digest النهائي 40 حرف Hex (160 بت). ملحوظة مهمة: SHA-1 ملوش Decrypt!",
        codeExplainEn: "Updates h0..h4 mod 2^32, joins them as 8-hex-digit words, and cross-checks against hashlib.sha1.",
        codeExplainAr: "جمع h0..h4 مع قص 32 بت وتكوين البصمة النهائية ومطابقتها مع hashlib.sha1.",
        render: () => `
          <div class="data-table-wrap">
            <table class="data-table">
              <thead><tr><th>Reg</th><th>Before (hᵢ)</th><th>+ Final Var</th><th>= New hᵢ (mod 2³²)</th><th>Binary</th></tr></thead>
              <tbody>
                ${["A", "B", "C", "D", "E"].map((nm, i) => `
                  <tr>
                    <td class="mono"><strong>h${i}</strong></td>
                    <td class="mono">${toHex(lastChunk.hBefore[i])}</td>
                    <td class="mono">+ ${toHex(lastChunk.finalVars[i])} (${nm})</td>
                    <td class="mono"><strong>${toHex(h[i])}</strong></td>
                    <td class="mono small">${toBin(h[i])}</td>
                  </tr>`).join("")}
              </tbody>
            </table>
          </div>
          <div class="formula-box" style="text-align:center;font-size:16px;letter-spacing:0.05em;background:var(--accent-soft);border-color:var(--accent-border);">
            SHA-1 = ${digest}
          </div>
          <p class="small muted">Check against browser native Web Crypto SHA-1 (<span class="mono">crypto.subtle.digest</span>, equivalent to Python's <span class="mono">hashlib.sha1</span>): <strong id="sha1-native-check" class="mono">Checking...</strong></p>`
      }
    ];

    return {
      summary: [
        { label: "Message", value: msg.length > 20 ? msg.slice(0, 20) + "…" : (msg || "(empty)"), sub: `${msgBits.length} bits (${chars.length} chars)` },
        { label: "Chunks", value: `${chunks.length} × 512b`, sub: `Padding: 1 + ${zeros}×0 + 64b` },
        { label: "Rounds", value: "80 rounds", sub: `${chunks.length * 80} total ops` },
        { label: "SHA-1 Digest (160-bit)", value: digest, sub: "40 hex chars (One-way!)", highlight: true }
      ],
      data: { message: msg, digest, msgBitsLen: msgBits.length, chunksCount: chunks.length },
      steps
    };
  }

  return { run, computeHashOnly, hexBitDiff };
})();
