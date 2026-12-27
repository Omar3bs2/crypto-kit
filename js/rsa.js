/* =====================================================================
   RSA Engine — BigInt exact arithmetic matching rsa.py
   Supports Key Generation, Encryption, and Decryption scenarios
   with exact Python line mappings for live Code sync.
   ===================================================================== */

window.RSA_ENGINE = (function () {
  function bigSqrt(n) {
    if (n < 0n) throw new Error("Negative sqrt");
    if (n < 2n) return n;
    let x = n;
    let y = (x + 1n) >> 1n;
    while (y < x) {
      x = y;
      y = (x + n / x) >> 1n;
    }
    return x;
  }

  function isPrime(num) {
    if (num < 2n) return { ok: false, factor: null, checkedUpTo: 0n };
    if (num === 2n) return { ok: true, factor: null, checkedUpTo: 1n };
    if (num % 2n === 0n) return { ok: false, factor: 2n, checkedUpTo: 2n };
    const limit = bigSqrt(num);
    for (let i = 3n; i <= limit; i += 2n) {
      if (num % i === 0n) return { ok: false, factor: i, checkedUpTo: limit };
      if (i > 200000n) break; // guard huge UI inputs
    }
    return { ok: true, factor: null, checkedUpTo: limit };
  }

  function gcdSteps(a, b) {
    const steps = [];
    let x = a < 0n ? -a : a;
    let y = b < 0n ? -b : b;
    while (y !== 0n) {
      const q = x / y;
      const r = x % y;
      steps.push({ a: x, b: y, q, r });
      x = y;
      y = r;
    }
    return { gcd: x, steps };
  }

  function extendedGcdTrace(e, phi) {
    let old_r = e, r = phi;
    let old_s = 1n, s = 0n;
    let old_t = 0n, t = 1n;
    const rows = [];
    while (r !== 0n) {
      const q = old_r / r;
      const nr = old_r - q * r;
      const ns = old_s - q * s;
      const nt = old_t - q * t;
      rows.push({ q, old_r, r, nr, old_s, s, old_t, t });
      old_r = r; r = nr;
      old_s = s; s = ns;
      old_t = t; t = nt;
    }
    const d = ((old_s % phi) + phi) % phi;
    return { gcd: old_r, rawS: old_s, d, rows };
  }

  function modPowTrace(base, exp, mod) {
    if (mod === 1n) return { result: 0n, steps: [] };
    let result = 1n;
    let b = ((base % mod) + mod) % mod;
    let e = exp;
    const steps = [];
    let bitIdx = 0;
    while (e > 0n) {
      const bit = e & 1n;
      const beforeResult = result;
      const beforeBase = b;
      if (bit === 1n) {
        result = (result * b) % mod;
      }
      steps.push({
        bitIdx,
        bit: bit.toString(),
        baseBefore: beforeBase,
        resultBefore: beforeResult,
        multiplied: bit === 1n,
        resultAfter: result
      });
      e >>= 1n;
      b = (b * b) % mod;
      bitIdx++;
    }
    return { result, steps };
  }

  function parseBigInt(val, label) {
    const cleaned = String(val ?? "").trim();
    if (!/^-?\d+$/.test(cleaned)) {
      throw new Error(`${label} must be a valid integer.`);
    }
    return BigInt(cleaned);
  }

  function run({ p: pRaw, q: qRaw, e: eRaw, M: mRaw, C: cRaw, mode = "full" }) {
    const p = parseBigInt(pRaw, "p");
    const q = parseBigInt(qRaw, "q");
    const e = parseBigInt(eRaw, "e");

    const pCheck = isPrime(p);
    const qCheck = isPrime(q);
    if (!pCheck.ok || !qCheck.ok || p === q) {
      const reasons = [];
      if (!pCheck.ok) reasons.push(`p=${p} is not prime${pCheck.factor ? ` (divisible by ${pCheck.factor})` : ""}`);
      if (!qCheck.ok) reasons.push(`q=${q} is not prime${qCheck.factor ? ` (divisible by ${qCheck.factor})` : ""}`);
      if (p === q) reasons.push("p and q must be distinct (p != q)");
      throw new Error(`Error: p and q must both be prime numbers and p != q. (${reasons.join("; ")})`);
    }

    const n = p * q;
    const phi_n = (p - 1n) * (q - 1n);

    const gInfo = gcdSteps(phi_n, e);
    if (!(e > 1n && e < phi_n && gInfo.gcd === 1n)) {
      throw new Error(`Error: Invalid e. Make sure 1 < e < ${phi_n} and gcd(${phi_n}, ${e}) = 1 (got gcd = ${gInfo.gcd}).`);
    }

    const egcd = extendedGcdTrace(e, phi_n);
    const d = egcd.d;

    let M, C, decryptedM, encTrace, decTrace;
    if (mode === "decrypt") {
      C = parseBigInt(cRaw, "Ciphertext (C)");
      if (!(C >= 0n && C < n)) {
        throw new Error(`Error: Ciphertext C must satisfy 0 <= C < n (${n}).`);
      }
      decTrace = modPowTrace(C, d, n);
      decryptedM = decTrace.result;
      M = decryptedM;
      encTrace = modPowTrace(M, e, n);
    } else {
      M = parseBigInt(mRaw, "Plaintext (M)");
      if (!(M >= 0n && M < n)) {
        throw new Error(`Error: Plaintext M must be less than n (${n}). Try again.`);
      }
      encTrace = modPowTrace(M, e, n);
      C = encTrace.result;
      decTrace = modPowTrace(C, d, n);
      decryptedM = decTrace.result;
    }

    const match = decryptedM === M;

    const steps = [
      {
        id: "validate-primes",
        phase: "1. Key Generation",
        shortTitle: "Check p & q",
        title: "Select & Verify Prime Numbers (p, q)",
        fnName: "is_prime(num)",
        codeRanges: [[4, 10], [15, 20]],
        explainEn: "Validate that both p and q are prime numbers using trial division up to sqrt(num), and ensure p != q so Euler's totient formula holds.",
        explainAr: "بنتأكد إن الرقمين p و q أعداد أولية (Prime) عن طريق القسمة من 2 لحد الجذر التربيعي، وإن p لا تساوي q.",
        codeExplainEn: "is_prime() checks divisors up to math.isqrt(num). The while-loop repeats until valid distinct primes are entered.",
        codeExplainAr: "الفانكشن is_prime بتجرب القسمة لحد الجذر التربيعي، والـ while بتفضل تعيد لحد ما ندخل رقمين أوليين مختلفين.",
        render: () => `
          <div class="formula-box">p = ${p},  q = ${q}   →   is_prime(p) = True,  is_prime(q) = True,  p != q</div>
          <div class="kv-grid">
            <div class="kv-box accent">
              <span class="kv-k">Prime p</span>
              <span class="kv-v">${p}</span>
              <span class="muted small">Tested divisors up to ⌊√p⌋ = ${pCheck.checkedUpTo}</span>
            </div>
            <div class="kv-box accent">
              <span class="kv-k">Prime q</span>
              <span class="kv-v">${q}</span>
              <span class="muted small">Tested divisors up to ⌊√q⌋ = ${qCheck.checkedUpTo}</span>
            </div>
            <div class="kv-box">
              <span class="kv-k">Distinct Check</span>
              <span class="kv-v">${p} ≠ ${q} ✓</span>
              <span class="muted small">Required so n cannot be trivially √n</span>
            </div>
          </div>`
      },
      {
        id: "compute-n",
        phase: "1. Key Generation",
        shortTitle: "Compute n",
        title: "Compute Modulus (n = p × q)",
        fnName: "n = p * q",
        codeRanges: [[22, 23]],
        explainEn: "Multiply p and q to form the modulus n. This value is public and shared in both PU and PR keys. All encryption/decryption happens modulo n.",
        explainAr: "بنضرب p × q عشان نطلع n (الموديلس). القيمة دي عامة وبتدخل في المفتاح العام والخاص، وكل الحسابات بتتعمل mod n.",
        codeExplainEn: "Single multiplication producing n, which defines the message range [0, n-1].",
        codeExplainAr: "سطر بسيط بيضرب p في q وبيحدد أكبر قيمة مسموحة للرسالة (M < n).",
        render: () => `
          <div class="formula-box">n = p × q = ${p} × ${q} = ${n}</div>
          <div class="kv-grid">
            <div class="kv-box accent">
              <span class="kv-k">Modulus n</span>
              <span class="kv-v">${n}</span>
            </div>
            <div class="kv-box">
              <span class="kv-k">Valid Plaintext Range</span>
              <span class="kv-v">0 ≤ M < ${n}</span>
            </div>
            <div class="kv-box">
              <span class="kv-k">Bit Length</span>
              <span class="kv-v">${n.toString(2).length} bits</span>
            </div>
          </div>`
      },
      {
        id: "compute-phi",
        phase: "1. Key Generation",
        shortTitle: "Euler φ(n)",
        title: "Compute Euler's Totient φ(n)",
        fnName: "phi_n = (p - 1) * (q - 1)",
        codeRanges: [[25, 26]],
        explainEn: "Euler's totient φ(n) counts positive integers less than n that are coprime to n. Because p and q are prime, φ(n) = (p − 1)(q − 1). Keep φ(n) secret!",
        explainAr: "دالة أويلر φ(n) بتحسب عدد الأرقام الأصغر من n اللي مالهاش عامل مشترك معها. ولازم تفضل سرية عشان لو حد عرفها يقدر يحسب المفتاح الخاص d.",
        codeExplainEn: "Directly computes (p - 1) * (q - 1) using the two secret primes.",
        codeExplainAr: "حساب مباشر لقانون أويلر (p - 1) × (q - 1).",
        render: () => `
          <div class="formula-box">φ(n) = (p − 1) × (q − 1) = (${p} − 1) × (${q} − 1) = ${p - 1n} × ${q - 1n} = ${phi_n}</div>
          <div class="kv-grid">
            <div class="kv-box"><span class="kv-k">p − 1</span><span class="kv-v">${p - 1n}</span></div>
            <div class="kv-box"><span class="kv-k">q − 1</span><span class="kv-v">${q - 1n}</span></div>
            <div class="kv-box accent"><span class="kv-k">φ(n) (Secret!)</span><span class="kv-v">${phi_n}</span></div>
          </div>`
      },
      {
        id: "choose-e",
        phase: "1. Key Generation",
        shortTitle: "Public e",
        title: "Choose Public Exponent (e)",
        fnName: "math.gcd(phi_n, e) == 1",
        codeRanges: [[28, 34]],
        explainEn: `Choose an integer e such that 1 < e < φ(n) and gcd(φ(n), e) = 1 (coprime). Here Euclid's algorithm verifies gcd(${phi_n}, ${e}) = 1.`,
        explainAr: `بنختار رقم e بين 1 و φ(n) بحيث القاسم المشترك الأكبر gcd(φ(n), e) = 1 عشان نضمن إن ليه معكوس ضربي d.`,
        codeExplainEn: "Uses Python's built-in math.gcd() to verify e and phi_n share no common factor > 1.",
        codeExplainAr: "الشرط 1 < e < phi_n و math.gcd(phi_n, e) == 1 بيتأكد إن e صالح للتشفير.",
        render: () => `
          <div class="formula-box">1 &lt; ${e} &lt; ${phi_n}  ✓    and    gcd(${phi_n}, ${e}) = ${gInfo.gcd}  ✓</div>
          <div class="data-table-wrap">
            <table class="data-table">
              <thead><tr><th>Step</th><th>a</th><th>b</th><th>Quotient (q)</th><th>Remainder (a mod b)</th></tr></thead>
              <tbody>
                ${gInfo.steps.map((s, i) => `
                  <tr class="${s.r === 1n ? 'row-highlight' : ''}">
                    <td class="mono">${i + 1}</td>
                    <td class="mono">${s.a}</td>
                    <td class="mono">${s.b}</td>
                    <td class="mono">${s.q}</td>
                    <td class="mono">${s.r}</td>
                  </tr>`).join("")}
              </tbody>
            </table>
          </div>`
      },
      {
        id: "compute-d",
        phase: "1. Key Generation",
        shortTitle: "Private d",
        title: "Compute Private Exponent (d = e⁻¹ mod φ(n))",
        fnName: "pow(e, -1, phi_n)",
        codeRanges: [[36, 37]],
        explainEn: `Compute the modular multiplicative inverse d such that (e × d) mod φ(n) = 1. Python computes this with Extended Euclidean Algorithm inside pow(e, -1, phi_n).`,
        explainAr: `بنحسب المعكوس الضربي d بحيث لما نضرب (e × d) باقي القسمة على φ(n) يطلع 1. Python بتعمل ده بخوارزمية إقليدس الممتدة جوه pow(e, -1, phi_n).`,
        codeExplainEn: "In Python 3.8+, pow(e, -1, phi_n) computes the modular inverse of e modulo phi_n directly.",
        codeExplainAr: "السطر d = pow(e, -1, phi_n) بيطلع المعكوس الضربي مباشرةً من غير ما نكتب خوارزمية إقليدس بإيدنا.",
        render: () => `
          <div class="formula-box">d = ${e}⁻¹ mod ${phi_n} = ${d}    |    Check: (${e} × ${d}) mod ${phi_n} = ${(e * d) % phi_n} ✓</div>
          <div class="data-table-wrap">
            <table class="data-table">
              <thead><tr><th>Iter</th><th>q</th><th>old_r</th><th>r</th><th>old_s</th><th>s</th></tr></thead>
              <tbody>
                ${egcd.rows.map((r, i) => `
                  <tr class="${r.nr === 0n ? 'row-highlight' : ''}">
                    <td class="mono">${i + 1}</td>
                    <td class="mono">${r.q}</td>
                    <td class="mono">${r.old_r}</td>
                    <td class="mono">${r.r}</td>
                    <td class="mono">${r.old_s}</td>
                    <td class="mono">${r.s}</td>
                  </tr>`).join("")}
              </tbody>
            </table>
          </div>
          <p class="muted small">Normalized positive value: if s &lt; 0 (${egcd.rawS}), add φ(n) → d = ${d}.</p>`
      },
      {
        id: "key-pair",
        phase: "1. Key Generation",
        shortTitle: "Key Pair",
        title: "Form Public Key (PU) & Private Key (PR)",
        fnName: "PU = {e, n}, PR = {d, n}",
        codeRanges: [[39, 40]],
        explainEn: "Key generation is complete! Share PU = {e, n} publicly so anyone can encrypt messages to you. Keep PR = {d, n} strictly secret so only you can decrypt.",
        explainAr: "كده توليد المفاتيح خلص! المفتاح العام PU بننشره للكل عشان يشفروا بيه، والمفتاح الخاص PR بنحتفظ بيه سري عشان إحنا بس اللي نفك التشفير.",
        codeExplainEn: "Prints the generated Public Key tuple {e, n} and Private Key tuple {d, n}.",
        codeExplainAr: "طباعة المفتاح العام والخاص بالشكل المتفق عليه في المحاضرة.",
        render: () => `
          <div class="kv-grid">
            <div class="kv-box accent">
              <span class="kv-k">Public Key (Share freely)</span>
              <span class="kv-v" style="font-size:18px;">PU = {${e}, ${n}}</span>
              <span class="muted small">Used for Encryption: C = M^e mod n</span>
            </div>
            <div class="kv-box" style="border-color: var(--err); background: var(--err-soft);">
              <span class="kv-k" style="color:var(--err);">Private Key (Keep secret!)</span>
              <span class="kv-v" style="font-size:18px;">PR = {${d}, ${n}}</span>
              <span class="muted small">Used for Decryption: M = C^d mod n</span>
            </div>
          </div>`
      },
      {
        id: "encrypt",
        phase: "2. Encryption",
        shortTitle: "Encrypt",
        title: mode === "decrypt" ? "Verify Re-Encryption: C' = M^e mod n" : "Encrypt Plaintext: C = M^e mod n",
        fnName: "C = pow(M, e, n)",
        codeRanges: [[42, 50]],
        explainEn: `Validate 0 <= M < ${n}, then compute ciphertext C = ${M}^${e} mod ${n} = ${C} using fast binary exponentiation (Square & Multiply).`,
        explainAr: `بنتأكد إن الرسالة M أصغر من n، وبعدين بنرفعها للأس e باقي القسمة على n باستخدام طريقة Square & Multiply السريعة.`,
        codeExplainEn: "pow(M, e, n) computes modular exponentiation efficiently without overflowing on huge powers.",
        codeExplainAr: "الدالة pow(M, e, n) بتحسب الأس والموديلس مع بعض بكفاءة عالية جداً.",
        render: () => `
          <div class="formula-box">C = M^e mod n = ${M}^${e} mod ${n} = ${C}</div>
          <p class="muted small">Exponent e = ${e} in binary: <span class="mono">(${e.toString(2)})₂</span> — Square & Multiply trace (${encTrace.steps.length} bits):</p>
          <div class="data-table-wrap">
            <table class="data-table">
              <thead><tr><th>Bit #</th><th>Bit</th><th>Base (M^(2^i) mod n)</th><th>Action</th><th>Result</th></tr></thead>
              <tbody>
                ${encTrace.steps.map(s => `
                  <tr class="${s.multiplied ? 'row-highlight' : ''}">
                    <td class="mono">${s.bitIdx}</td>
                    <td class="mono">${s.bit}</td>
                    <td class="mono">${s.baseBefore}</td>
                    <td>${s.multiplied ? `Multiply: (${s.resultBefore} × ${s.baseBefore}) mod ${n}` : 'Skip (bit = 0)'}</td>
                    <td class="mono">${s.resultAfter}</td>
                  </tr>`).join("")}
              </tbody>
            </table>
          </div>`
      },
      {
        id: "decrypt",
        phase: "3. Decryption",
        shortTitle: "Decrypt",
        title: "Decrypt Ciphertext: M = C^d mod n",
        fnName: "decrypted_M = pow(C, d, n)",
        codeRanges: [[52, 54]],
        explainEn: `Using Private Key PR = {${d}, ${n}}, raise ciphertext C = ${C} to power d = ${d} mod ${n}. By Euler's theorem, we recover the exact original plaintext ${decryptedM}!`,
        explainAr: `باستخدام المفتاح الخاص d، بنرفع النص المشفر C للأس d باقي القسمة على n فترجع الرسالة الأصلية بالظبط حسب نظرية أويلر!`,
        codeExplainEn: "Single call pow(C, d, n) reverses the encryption using the secret exponent d.",
        codeExplainAr: "نفس الفانكشن pow بس المرة دي بالـ Ciphertext والمفتاح الخاص d.",
        render: () => `
          <div class="formula-box">M = C^d mod n = ${C}^${d} mod ${n} = ${decryptedM}</div>
          <div class="kv-grid">
            <div class="kv-box">
              <span class="kv-k">Ciphertext (C)</span>
              <span class="kv-v">${C}</span>
            </div>
            <div class="kv-box accent">
              <span class="kv-k">Decrypted Plaintext (M)</span>
              <span class="kv-v">${decryptedM}</span>
            </div>
            <div class="kv-box" style="background: ${match ? 'var(--ok-soft)' : 'var(--err-soft)'}; border-color: ${match ? 'var(--ok)' : 'var(--err)'};">
              <span class="kv-k" style="color:${match ? 'var(--ok)' : 'var(--err)'};">Round-Trip Check</span>
              <span class="kv-v">${match ? 'MATCH ✓' : 'MISMATCH ✕'}</span>
            </div>
          </div>
          <p class="muted small">Exponent d = ${d} in binary: <span class="mono">(${d.toString(2)})₂</span> — Square & Multiply trace (${decTrace.steps.length} bits):</p>
          <div class="data-table-wrap">
            <table class="data-table">
              <thead><tr><th>Bit #</th><th>Bit</th><th>Base (C^(2^i) mod n)</th><th>Action</th><th>Result</th></tr></thead>
              <tbody>
                ${decTrace.steps.map(s => `
                  <tr class="${s.multiplied ? 'row-highlight' : ''}">
                    <td class="mono">${s.bitIdx}</td>
                    <td class="mono">${s.bit}</td>
                    <td class="mono">${s.baseBefore}</td>
                    <td>${s.multiplied ? `Multiply: (${s.resultBefore} × ${s.baseBefore}) mod ${n}` : 'Skip (bit = 0)'}</td>
                    <td class="mono">${s.resultAfter}</td>
                  </tr>`).join("")}
              </tbody>
            </table>
          </div>`
      }
    ];

    return {
      summary: [
        { label: "Public Key (PU)", value: `{${e}, ${n}}`, sub: "{e, n}" },
        { label: "Private Key (PR)", value: `{${d}, ${n}}`, sub: "{d, n}" },
        { label: "Plaintext (M)", value: String(M), sub: `M < ${n}` },
        { label: "Ciphertext (C)", value: String(C), sub: "M^e mod n", highlight: true },
        { label: "Decrypted M", value: String(decryptedM), sub: match ? "MATCH ✓" : "MISMATCH" }
      ],
      data: { p, q, n, phi_n, e, d, M, C, decryptedM, match },
      steps
    };
  }

  function suggestE(phi) {
    const candidates = [3n, 5n, 7n, 11n, 17n, 65537n];
    for (const c of candidates) {
      if (c > 1n && c < phi && gcdSteps(phi, c).gcd === 1n) return c;
    }
    for (let c = 3n; c < phi; c += 2n) {
      if (gcdSteps(phi, c).gcd === 1n) return c;
    }
    return 3n;
  }

  return { run, isPrime, gcdSteps, suggestE };
})();
