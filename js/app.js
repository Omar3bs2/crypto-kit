/* =====================================================================
   CryptoKit — Main Interactive Controller
   Step playback + Live Python Code Sync + Oral Exam Guide
   ===================================================================== */

(function () {
  "use strict";

  const state = {
    algo: "rsa",
    theme: localStorage.getItem("ck_theme") || "light",
    showAr: localStorage.getItem("ck_ar") !== "0",
    codeOpen: false,
    codeView: "full", // "full" | "snippet"
    viewMode: "step", // "step" | "all"
    playing: false,
    playTimer: null,
    stepIdx: { rsa: 0, des: 0, sha1: 0 },

    // Interactive inspector sub-state
    desRoundIdx: 0,
    desSboxIdx: 0,
    sha1ChunkIdx: 0,
    sha1RoundIdx: 0,

    // Inputs per algorithm
    inputs: {
      rsa: { mode: "full", p: "61", q: "53", e: "17", M: "65", C: "2790" },
      des: { mode: "encrypt", dataHex: "0123456789ABCDEF", keyHex: "133457799BBCDFF1" },
      sha1: { mode: "hash", message: "Cryptography", verifyMsg: "Cryptography" }
    },

    // Computed trace results per algorithm
    results: { rsa: null, des: null, sha1: null },
    errors: { rsa: null, des: null, sha1: null }
  };

  // DOM refs
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  const els = {
    html: document.documentElement,
    inputSection: $("#input-section"),
    summaryStrip: $("#summary-strip"),
    stepRail: $("#step-rail"),
    stepsColumn: $("#steps-column"),
    workspaceGrid: $("#workspace-grid"),
    stepCounter: $("#step-counter"),
    btnPrev: $("#btn-prev"),
    btnNext: $("#btn-next"),
    btnPlay: $("#btn-play"),
    btnPlayLabel: $("#btn-play-label"),
    playSpeed: $("#play-speed"),
    btnViewMode: $("#btn-view-mode"),
    viewModeLabel: $("#view-mode-label"),
    btnCodeToggle: $("#btn-code-toggle"),
    codeLineBadge: $("#code-line-badge"),
    codePanel: $("#code-panel"),
    codeFilename: $("#code-filename"),
    codeExplainEn: $("#code-explain-en"),
    codeExplainAr: $("#code-explain-ar"),
    codeStepLabel: $("#code-step-label"),
    codeFnBadge: $("#code-fn-badge"),
    codeScrollArea: $("#code-scroll-area"),
    codeLines: $("#code-lines"),
    codeRangeFooter: $("#code-range-footer"),
    btnCopyCode: $("#btn-copy-code"),
    btnCloseCode: $("#btn-close-code"),
    btnGuide: $("#btn-guide"),
    btnCloseGuide: $("#btn-close-guide"),
    guideModal: $("#guide-modal"),
    guideBody: $("#guide-modal-body"),
    btnArToggle: $("#btn-ar-toggle"),
    btnTheme: $("#btn-theme"),
    toast: $("#toast")
  };

  let toastTimer = null;
  function showToast(msg) {
    els.toast.textContent = msg;
    els.toast.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { els.toast.hidden = true; }, 2200);
  }

  function escapeHtml(s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  // Lightweight safe Python syntax highlighter
  function highlightPythonLine(rawLine) {
    let commentPart = "";
    let codePart = rawLine;
    // Split comment only outside quotes
    let inStr = null;
    for (let i = 0; i < rawLine.length; i++) {
      const ch = rawLine[i];
      if ((ch === '"' || ch === "'") && rawLine[i - 1] !== "\\") {
        if (!inStr) inStr = ch;
        else if (inStr === ch) inStr = null;
      } else if (ch === "#" && !inStr) {
        codePart = rawLine.slice(0, i);
        commentPart = rawLine.slice(i);
        break;
      }
    }

    const tokenRe = /((?:f|r|b)?(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|\b(?:def|return|if|elif|else|for|in|while|break|and|or|not|import|from|True|False|None|raise|as)\b|\b(?:0x[0-9a-fA-F]+|\d+)\b|\b([A-Za-z_]\w*)(?=\s*\())/g;
    let out = "";
    let last = 0;
    let m;
    while ((m = tokenRe.exec(codePart)) !== null) {
      out += escapeHtml(codePart.slice(last, m.index));
      const tok = m[0];
      if (tok.startsWith('"') || tok.startsWith("'") || /^[frb]["']/.test(tok)) {
        out += `<span class="tok-str">${escapeHtml(tok)}</span>`;
      } else if (/^(0x|\d)/.test(tok)) {
        out += `<span class="tok-num">${escapeHtml(tok)}</span>`;
      } else if (m[2]) {
        out += `<span class="tok-fn">${escapeHtml(tok)}</span>`;
      } else {
        out += `<span class="tok-kw">${escapeHtml(tok)}</span>`;
      }
      last = tokenRe.lastIndex;
    }
    out += escapeHtml(codePart.slice(last));
    if (commentPart) {
      out += `<span class="tok-com">${escapeHtml(commentPart)}</span>`;
    }
    return out || " ";
  }

  function formatRanges(ranges) {
    if (!ranges || !ranges.length) return "—";
    return ranges.map(([a, b]) => (a === b ? `L${a}` : `L${a}–${b}`)).join(", ");
  }

  function isLineHighlighted(lineNum, ranges) {
    if (!ranges) return false;
    return ranges.some(([a, b]) => lineNum >= a && lineNum <= b);
  }

  // ================= COMPUTE =================
  function computeAlgo(algo) {
    state.errors[algo] = null;
    try {
      if (algo === "rsa") {
        state.results.rsa = window.RSA_ENGINE.run(state.inputs.rsa);
      } else if (algo === "des") {
        state.results.des = window.DES_ENGINE.run(state.inputs.des);
      } else if (algo === "sha1") {
        state.results.sha1 = window.SHA1_ENGINE.run(state.inputs.sha1.message);
      }
      const stepsLen = state.results[algo].steps.length;
      if (state.stepIdx[algo] >= stepsLen) state.stepIdx[algo] = stepsLen - 1;
      if (state.stepIdx[algo] < 0) state.stepIdx[algo] = 0;
    } catch (err) {
      state.errors[algo] = err.message || String(err);
    }
  }

  // ================= RENDER INPUT CARD =================
  function renderInputCard() {
    const a = state.algo;
    const inp = state.inputs[a];
    const err = state.errors[a];
    let html = "";

    if (a === "rsa") {
      html = `
        <div class="input-header">
          <div class="algo-heading">
            <div class="algo-heading-row">
              <h1 class="algo-title">RSA Cryptosystem</h1>
              <span class="algo-badge">Asymmetric · Public-Key</span>
            </div>
            <p class="algo-desc">Key generation from primes p &amp; q, modular encryption (C = M<sup>e</sup> mod n), and decryption (M = C<sup>d</sup> mod n).</p>
          </div>
          <div class="scenario-switch" role="group" aria-label="RSA scenario">
            <button class="scenario-btn ${inp.mode === 'full' ? 'active' : ''}" data-rsa-mode="full">Encrypt + Decrypt</button>
            <button class="scenario-btn ${inp.mode === 'decrypt' ? 'active' : ''}" data-rsa-mode="decrypt">Decrypt Given C</button>
          </div>
        </div>
        <form class="input-form-grid" id="algo-form">
          <div class="field"><label>Prime p</label><input name="p" value="${escapeHtml(inp.p)}" inputmode="numeric" /></div>
          <div class="field"><label>Prime q</label><input name="q" value="${escapeHtml(inp.q)}" inputmode="numeric" /></div>
          <div class="field"><label>Public e <span class="hint">gcd(φ,e)=1</span></label><input name="e" value="${escapeHtml(inp.e)}" inputmode="numeric" /></div>
          ${inp.mode === "decrypt"
            ? `<div class="field"><label>Ciphertext C <span class="hint">C &lt; n</span></label><input name="C" value="${escapeHtml(inp.C)}" inputmode="numeric" /></div>`
            : `<div class="field"><label>Plaintext M <span class="hint">M &lt; n</span></label><input name="M" value="${escapeHtml(inp.M)}" inputmode="numeric" /></div>`}
          <div class="form-actions">
            <button type="submit" class="btn-primary">Run RSA</button>
            <button type="button" class="btn-secondary" id="rsa-suggest-e">Suggest e</button>
            ${state.results.rsa && inp.mode === "full"
              ? `<button type="button" class="btn-secondary" id="rsa-send-c">Send C → Decrypt</button>` : ""}
          </div>
        </form>
        <div class="presets-row">
          <span>Presets:</span>
          <button type="button" class="preset-chip" data-rsa-preset="61,53,17,65">Classic (p=61, q=53, e=17, M=65)</button>
          <button type="button" class="preset-chip" data-rsa-preset="17,11,7,88">Lecture Small (p=17, q=11, e=7, M=88)</button>
          <button type="button" class="preset-chip" data-rsa-preset="23,19,5,123">Medium (p=23, q=19, e=5, M=123)</button>
        </div>
        ${err ? `<div class="input-error">${escapeHtml(err)}</div>` : ""}`;
    } else if (a === "des") {
      html = `
        <div class="input-header">
          <div class="algo-heading">
            <div class="algo-heading-row">
              <h1 class="algo-title">DES (Data Encryption Standard)</h1>
              <span class="algo-badge">Symmetric · 64-Bit Block</span>
            </div>
            <p class="algo-desc">16-round Feistel cipher using PC-1, PC-2, IP, Expansion E, 8 S-Boxes, P-Box, and FP (IP⁻¹).</p>
          </div>
          <div class="scenario-switch" role="group" aria-label="DES scenario">
            <button class="scenario-btn ${inp.mode === 'encrypt' ? 'active' : ''}" data-des-mode="encrypt">Encryption (K1→K16)</button>
            <button class="scenario-btn ${inp.mode === 'decrypt' ? 'active' : ''}" data-des-mode="decrypt">Decryption (K16→K1)</button>
          </div>
        </div>
        <form class="input-form-grid" id="algo-form">
          <div class="field grow">
            <label>${inp.mode === "encrypt" ? "Plaintext (16 hex)" : "Ciphertext (16 hex)"} <span class="hint">64 bits</span></label>
            <input name="dataHex" value="${escapeHtml(inp.dataHex)}" maxlength="16" spellcheck="false" />
          </div>
          <div class="field grow">
            <label>Key (16 hex) <span class="hint">56 effective bits</span></label>
            <input name="keyHex" value="${escapeHtml(inp.keyHex)}" maxlength="16" spellcheck="false" />
          </div>
          <div class="form-actions">
            <button type="submit" class="btn-primary">Run ${inp.mode === "encrypt" ? "Encrypt" : "Decrypt"}</button>
            ${state.results.des
              ? `<button type="button" class="btn-secondary" id="des-flip-output">Use Output to ${inp.mode === "encrypt" ? "Decrypt" : "Encrypt"}</button>` : ""}
          </div>
        </form>
        <div class="presets-row">
          <span>Presets:</span>
          <button type="button" class="preset-chip" data-des-preset="0123456789ABCDEF,133457799BBCDFF1,encrypt">Built-in Example (Encrypt)</button>
          <button type="button" class="preset-chip" data-des-preset="85E813540F0AB405,133457799BBCDFF1,decrypt">Built-in Example (Decrypt)</button>
          <button type="button" class="preset-chip" data-des-preset="02468ACEECA86420,0F1571C947D9E859,encrypt">Textbook Vector</button>
        </div>
        ${err ? `<div class="input-error">${escapeHtml(err)}</div>` : ""}`;
    } else if (a === "sha1") {
      const origDigest = state.results.sha1 ? state.results.sha1.data.digest : "";
      let verifyHtml = "";
      if (inp.mode === "verify" && state.results.sha1 && !err) {
        const vMsg = inp.verifyMsg;
        let vDigest = "";
        let vErr = null;
        if ([...vMsg].some(c => c.charCodeAt(0) > 127)) {
          vErr = "Verification text must be ASCII only.";
        } else {
          vDigest = window.SHA1_ENGINE.computeHashOnly(vMsg);
        }
        if (vErr) {
          verifyHtml = `<div class="input-error">${escapeHtml(vErr)}</div>`;
        } else {
          const same = vDigest === origDigest;
          const bitDiff = window.SHA1_ENGINE.hexBitDiff(origDigest, vDigest);
          const pct = ((bitDiff / 160) * 100).toFixed(1);
          const colored = [...vDigest].map((ch, i) =>
            ch === origDigest[i] ? `<span class="hex-diff-match">${ch}</span>` : `<span class="hex-diff-miss">${ch}</span>`
          ).join("");
          verifyHtml = `
            <div class="verify-box">
              <div class="verify-result-row">
                <span class="status-pill ${same ? 'ok' : 'bad'}">${same ? '✓ INTEGRITY VERIFIED (MATCH)' : '✕ TAMPERED (MISMATCH)'}</span>
                <span class="muted small">Bit difference (Avalanche Effect): <strong>${bitDiff} / 160 bits (${pct}%)</strong></span>
              </div>
              <div class="small mono">Original: ${origDigest}</div>
              <div class="small mono">Verify&nbsp;&nbsp;: ${colored}</div>
            </div>`;
        }
      }

      html = `
        <div class="input-header">
          <div class="algo-heading">
            <div class="algo-heading-row">
              <h1 class="algo-title">SHA-1 Hash Function</h1>
              <span class="algo-badge">One-Way · 160-Bit Digest</span>
            </div>
            <p class="algo-desc">Transforms any ASCII message into a fixed 40-hex-character fingerprint (Steps 1–12). No decryption — used for integrity checking.</p>
          </div>
          <div class="scenario-switch" role="group" aria-label="SHA-1 scenario">
            <button class="scenario-btn ${inp.mode === 'hash' ? 'active' : ''}" data-sha1-mode="hash">Hash Step-by-Step</button>
            <button class="scenario-btn ${inp.mode === 'verify' ? 'active' : ''}" data-sha1-mode="verify">Integrity Verify</button>
          </div>
        </div>
        <form class="input-form-grid" id="algo-form">
          <div class="field grow">
            <label>Original Message <span class="hint">ASCII only</span></label>
            <input name="message" value="${escapeHtml(inp.message)}" spellcheck="false" />
          </div>
          ${inp.mode === "verify" ? `
            <div class="field grow">
              <label>Received / Tampered Message <span class="hint">Compare hash</span></label>
              <input name="verifyMsg" value="${escapeHtml(inp.verifyMsg)}" spellcheck="false" />
            </div>` : ""}
          <div class="form-actions">
            <button type="submit" class="btn-primary">Compute SHA-1</button>
          </div>
        </form>
        <div class="presets-row">
          <span>Presets:</span>
          <button type="button" class="preset-chip" data-sha1-preset="Cryptography">"Cryptography" (Default)</button>
          <button type="button" class="preset-chip" data-sha1-preset="abc">"abc" (FIPS vector)</button>
          <button type="button" class="preset-chip" data-sha1-preset="Hello World">"Hello World"</button>
          <button type="button" class="preset-chip" data-sha1-preset="The quick brown fox jumps over the lazy dog and more text!">2-Chunk (&gt;55 chars)</button>
        </div>
        <div class="info-banner">
          <span><strong>Why no Decryption?</strong> SHA-1 is a <em>one-way cryptographic hash</em> (information is compressed mod 2<sup>32</sup>). Use <strong>Integrity Verify</strong> to test changing even 1 letter!</span>
          <span class="ar-note" dir="rtl" style="padding:3px 9px;background:transparent;border:none;font-size:12.5px;">ملحوظة: SHA-1 ملوش Decrypt لأنه Hash في اتجاه واحد.</span>
        </div>
        ${verifyHtml}
        ${err ? `<div class="input-error">${escapeHtml(err)}</div>` : ""}`;
    }

    els.inputSection.innerHTML = html;
    bindInputEvents();
  }

  function bindInputEvents() {
    const form = $("#algo-form", els.inputSection);
    if (form) {
      form.addEventListener("submit", (ev) => {
        ev.preventDefault();
        stopPlay();
        const fd = new FormData(form);
        const inp = state.inputs[state.algo];
        for (const [k, v] of fd.entries()) inp[k] = v;
        if (state.algo === "sha1" && inp.mode === "hash") {
          inp.verifyMsg = inp.message;
        }
        computeAlgo(state.algo);
        renderAll();
      });
    }

    // RSA controls
    $$("[data-rsa-mode]", els.inputSection).forEach(btn => {
      btn.addEventListener("click", () => {
        stopPlay();
        const mode = btn.dataset.rsaMode;
        if (mode === "decrypt" && state.results.rsa) {
          state.inputs.rsa.C = String(state.results.rsa.data.C);
        }
        state.inputs.rsa.mode = mode;
        computeAlgo("rsa");
        renderAll();
      });
    });
    $$("[data-rsa-preset]", els.inputSection).forEach(btn => {
      btn.addEventListener("click", () => {
        stopPlay();
        const [p, q, e, M] = btn.dataset.rsaPreset.split(",");
        state.inputs.rsa = { ...state.inputs.rsa, mode: "full", p, q, e, M };
        computeAlgo("rsa");
        state.stepIdx.rsa = 0;
        renderAll();
      });
    });
    const sugBtn = $("#rsa-suggest-e", els.inputSection);
    if (sugBtn) {
      sugBtn.addEventListener("click", () => {
        try {
          const p = BigInt(form.elements.p.value.trim());
          const q = BigInt(form.elements.q.value.trim());
          const phi = (p - 1n) * (q - 1n);
          const e = window.RSA_ENGINE.suggestE(phi);
          state.inputs.rsa.p = String(p);
          state.inputs.rsa.q = String(q);
          state.inputs.rsa.e = String(e);
          showToast(`Suggested valid e = ${e}`);
          computeAlgo("rsa");
          renderAll();
        } catch {
          showToast("Enter valid prime p and q first");
        }
      });
    }
    const sendCBtn = $("#rsa-send-c", els.inputSection);
    if (sendCBtn) {
      sendCBtn.addEventListener("click", () => {
        state.inputs.rsa.C = String(state.results.rsa.data.C);
        state.inputs.rsa.mode = "decrypt";
        computeAlgo("rsa");
        state.stepIdx.rsa = state.results.rsa.steps.length - 1;
        renderAll();
        showToast("Switched to Decrypt with C = " + state.inputs.rsa.C);
      });
    }

    // DES controls
    $$("[data-des-mode]", els.inputSection).forEach(btn => {
      btn.addEventListener("click", () => {
        stopPlay();
        state.inputs.des.mode = btn.dataset.desMode;
        computeAlgo("des");
        renderAll();
      });
    });
    $$("[data-des-preset]", els.inputSection).forEach(btn => {
      btn.addEventListener("click", () => {
        stopPlay();
        const [dataHex, keyHex, mode] = btn.dataset.desPreset.split(",");
        state.inputs.des = { dataHex, keyHex, mode };
        state.desRoundIdx = 0;
        state.desSboxIdx = 0;
        computeAlgo("des");
        state.stepIdx.des = 0;
        renderAll();
      });
    });
    const desFlip = $("#des-flip-output", els.inputSection);
    if (desFlip) {
      desFlip.addEventListener("click", () => {
        stopPlay();
        const res = state.results.des.data;
        state.inputs.des.dataHex = res.outputHex;
        state.inputs.des.mode = res.mode === "encrypt" ? "decrypt" : "encrypt";
        computeAlgo("des");
        state.stepIdx.des = 0;
        renderAll();
        showToast(`Loaded ${res.outputHex} for ${state.inputs.des.mode}ion`);
      });
    }

    // SHA-1 controls
    $$("[data-sha1-mode]", els.inputSection).forEach(btn => {
      btn.addEventListener("click", () => {
        stopPlay();
        state.inputs.sha1.mode = btn.dataset.sha1Mode;
        if (state.inputs.sha1.mode === "verify" && !state.inputs.sha1.verifyMsg) {
          state.inputs.sha1.verifyMsg = state.inputs.sha1.message;
        }
        renderInputCard();
      });
    });
    $$("[data-sha1-preset]", els.inputSection).forEach(btn => {
      btn.addEventListener("click", () => {
        stopPlay();
        const msg = btn.dataset.sha1Preset;
        state.inputs.sha1.message = msg;
        state.inputs.sha1.verifyMsg = msg;
        state.sha1ChunkIdx = 0;
        state.sha1RoundIdx = 0;
        computeAlgo("sha1");
        state.stepIdx.sha1 = 0;
        renderAll();
      });
    });
  }

  // ================= RENDER SUMMARY =================
  function renderSummary() {
    const res = state.results[state.algo];
    if (!res) {
      els.summaryStrip.innerHTML = "";
      return;
    }
    els.summaryStrip.innerHTML = res.summary.map(m => `
      <div class="metric-card ${m.highlight ? 'highlight' : ''}">
        <span class="metric-label">${escapeHtml(m.label)}</span>
        <span class="metric-value">${escapeHtml(m.value)}</span>
        <span class="metric-sub">${escapeHtml(m.sub || "")}</span>
      </div>`).join("");
  }

  // ================= RENDER STEP RAIL & CARDS =================
  function renderSteps() {
    const res = state.results[state.algo];
    if (!res) {
      els.stepRail.innerHTML = "";
      els.stepsColumn.innerHTML = `<div class="card" style="padding:24px;color:var(--muted);">Fix the input error above to run the step-by-step trace.</div>`;
      els.stepCounter.textContent = "Step 0 / 0";
      els.btnPrev.disabled = true;
      els.btnNext.disabled = true;
      els.codeLineBadge.textContent = "L—";
      return;
    }

    const steps = res.steps;
    const cur = state.stepIdx[state.algo];
    const total = steps.length;

    els.stepCounter.textContent = `Step ${cur + 1} / ${total}`;
    els.btnPrev.disabled = cur === 0;
    els.btnNext.disabled = cur >= total - 1;

    // Update signature Code button badge with current step's exact Python line range
    els.codeLineBadge.textContent = formatRanges(steps[cur].codeRanges);

    // Rail
    els.stepRail.innerHTML = steps.map((s, i) => `
      <button type="button" class="rail-pill ${i === cur ? 'active' : (i < cur ? 'done' : '')}" data-step-jump="${i}">
        <span class="rail-num">${i + 1}</span>
        <span>${escapeHtml(s.shortTitle)}</span>
      </button>`).join("");

    $$("[data-step-jump]", els.stepRail).forEach(btn => {
      btn.addEventListener("click", () => {
        stopPlay();
        goToStep(Number(btn.dataset.stepJump));
      });
    });

    // Auto-scroll active pill into view
    const activePill = $(".rail-pill.active", els.stepRail);
    if (activePill) {
      activePill.scrollIntoView({ behavior: "smooth", inline: "center", block: "nearest" });
    }

    // Render cards (either single active step or all steps)
    const toRender = state.viewMode === "all"
      ? steps.map((s, i) => ({ s, i }))
      : [{ s: steps[cur], i: cur }];

    els.stepsColumn.innerHTML = toRender.map(({ s, i }) => `
      <article class="step-card ${i === cur ? 'is-active' : ''}" id="step-card-${i}" data-step-card="${i}">
        <header class="step-card-header">
          <div class="step-title-block">
            <div class="step-number-badge">${i + 1}</div>
            <div class="step-heading-text">
              <span class="step-phase">${escapeHtml(s.phase)}</span>
              <h2 class="step-title">${escapeHtml(s.title)}</h2>
            </div>
          </div>
          <div class="step-header-actions">
            <button type="button" class="inline-code-btn" data-open-code-step="${i}" title="View & highlight this step in Python code">
              &lt;/&gt; Code · ${formatRanges(s.codeRanges)}
            </button>
          </div>
        </header>
        <div class="step-card-body">
          <p class="step-explain-en">${escapeHtml(s.explainEn)}</p>
          <p class="ar-note" dir="rtl">${escapeHtml(s.explainAr)}</p>
          ${s.render(state)}
        </div>
      </article>`).join("");

    // Bind inline Code buttons (jumps to that step and opens Code panel!)
    $$("[data-open-code-step]", els.stepsColumn).forEach(btn => {
      btn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const idx = Number(btn.dataset.openCodeStep);
        state.stepIdx[state.algo] = idx;
        state.codeOpen = true;
        syncCodePanel();
        renderSteps();
      });
    });

    // Clicking a step card in Show All mode selects it and syncs Code!
    if (state.viewMode === "all") {
      $$("[data-step-card]", els.stepsColumn).forEach(card => {
        card.addEventListener("click", (ev) => {
          if (ev.target.closest("button, select, input, tr[data-sha1-round-row]")) return;
          const idx = Number(card.dataset.stepCard);
          if (idx !== state.stepIdx[state.algo]) {
            state.stepIdx[state.algo] = idx;
            updateActiveHighlightOnly();
          }
        });
      });
    }

    // Bind DES interactive inspectors
    $$("[data-des-round-select]", els.stepsColumn).forEach(sel => {
      sel.addEventListener("change", () => {
        state.desRoundIdx = Number(sel.value);
        renderSteps();
      });
    });
    $$("[data-des-sbox-select]", els.stepsColumn).forEach(btn => {
      btn.addEventListener("click", () => {
        state.desSboxIdx = Number(btn.dataset.desSboxSelect);
        renderSteps();
      });
    });

    // Bind SHA-1 interactive inspectors
    $$("[data-sha1-chunk-select]", els.stepsColumn).forEach(sel => {
      sel.addEventListener("change", () => {
        state.sha1ChunkIdx = Number(sel.value);
        renderSteps();
      });
    });
    $$("[data-sha1-round-select]", els.stepsColumn).forEach(sel => {
      sel.addEventListener("change", () => {
        state.sha1RoundIdx = Number(sel.value);
        renderSteps();
      });
    });
    $$("[data-sha1-round-row]", els.stepsColumn).forEach(row => {
      row.addEventListener("click", () => {
        state.sha1RoundIdx = Number(row.dataset.sha1RoundRow);
        renderSteps();
      });
    });

    // Native browser SHA-1 check
    if (state.algo === "sha1") {
      verifySha1Native(state.inputs.sha1.message, res.data.digest);
    }

    syncCodePanel();
  }

  function updateActiveHighlightOnly() {
    const res = state.results[state.algo];
    if (!res) return;
    const cur = state.stepIdx[state.algo];
    els.stepCounter.textContent = `Step ${cur + 1} / ${res.steps.length}`;
    els.codeLineBadge.textContent = formatRanges(res.steps[cur].codeRanges);
    els.btnPrev.disabled = cur === 0;
    els.btnNext.disabled = cur >= res.steps.length - 1;
    $$("[data-step-card]", els.stepsColumn).forEach(c => {
      c.classList.toggle("is-active", Number(c.dataset.stepCard) === cur);
    });
    $$(".rail-pill", els.stepRail).forEach((p, i) => {
      p.classList.toggle("active", i === cur);
      p.classList.toggle("done", i < cur);
    });
    syncCodePanel();
  }

  async function verifySha1Native(message, expected) {
    const el = $("#sha1-native-check");
    if (!el) return;
    try {
      if (window.crypto && window.crypto.subtle) {
        const buf = new TextEncoder().encode(message);
        const hashBuf = await window.crypto.subtle.digest("SHA-1", buf);
        const nativeHex = Array.from(new Uint8Array(hashBuf))
          .map(b => b.toString(16).padStart(2, "0")).join("");
        const ok = nativeHex === expected;
        el.textContent = ok ? "MATCH ✓" : "MISMATCH ✕";
        el.style.color = ok ? "var(--ok)" : "var(--err)";
      } else {
        el.textContent = "(Web Crypto unavailable on this context)";
      }
    } catch {
      el.textContent = "(Skipped)";
    }
  }

  // ================= LIVE PYTHON CODE SYNC PANEL =================
  function syncCodePanel() {
    els.workspaceGrid.classList.toggle("code-open", state.codeOpen);
    els.codePanel.hidden = !state.codeOpen;
    els.btnCodeToggle.classList.toggle("active", state.codeOpen);
    els.btnCodeToggle.setAttribute("aria-expanded", String(state.codeOpen));

    if (!state.codeOpen) return;

    const src = window.PYTHON_SOURCES[state.algo];
    const res = state.results[state.algo];
    const lines = src.code.split("\n");
    els.codeFilename.textContent = src.filename;

    if (!res) {
      els.codeLines.innerHTML = lines.map((l, i) =>
        `<div class="code-line"><span class="ln">${i + 1}</span><span class="lc">${highlightPythonLine(l)}</span></div>`
      ).join("");
      return;
    }

    const cur = state.stepIdx[state.algo];
    const step = res.steps[cur];
    const ranges = step.codeRanges || [];

    els.codeStepLabel.textContent = `Step ${cur + 1}`;
    els.codeFnBadge.textContent = step.fnName || "";
    els.codeExplainEn.textContent = step.codeExplainEn || step.explainEn;
    els.codeExplainAr.textContent = step.codeExplainAr || step.explainAr;
    els.codeRangeFooter.textContent = `Highlighted: ${formatRanges(ranges)}`;

    let html = "";
    if (state.codeView === "snippet" && ranges.length) {
      ranges.forEach(([start, end], rIdx) => {
        if (rIdx > 0) {
          html += `<div class="code-sep">⋮  Lines skipped  ⋮</div>`;
        }
        const s = Math.max(1, start);
        const e = Math.min(lines.length, end);
        for (let ln = s; ln <= e; ln++) {
          html += `<div class="code-line hl" data-ln="${ln}"><span class="ln">${ln}</span><span class="lc">${highlightPythonLine(lines[ln - 1])}</span></div>`;
        }
      });
    } else {
      for (let ln = 1; ln <= lines.length; ln++) {
        const hl = isLineHighlighted(ln, ranges);
        html += `<div class="code-line${hl ? ' hl' : ''}" data-ln="${ln}"><span class="ln">${ln}</span><span class="lc">${highlightPythonLine(lines[ln - 1])}</span></div>`;
      }
    }

    els.codeLines.innerHTML = html;

    // Auto-scroll to the first highlighted line in Full File mode
    if (state.codeView === "full" && ranges.length) {
      const firstLn = ranges[0][0];
      const targetEl = $(`.code-line[data-ln="${firstLn}"]`, els.codeLines);
      if (targetEl) {
        const containerRect = els.codeScrollArea.getBoundingClientRect();
        const targetRect = targetEl.getBoundingClientRect();
        const top = Math.max(0, els.codeScrollArea.scrollTop + (targetRect.top - containerRect.top) - 18);
        els.codeScrollArea.scrollTo({ top, behavior: "smooth" });
      }
    } else {
      els.codeScrollArea.scrollTop = 0;
    }
  }

  // ================= STEP NAVIGATION =================
  function goToStep(idx) {
    const res = state.results[state.algo];
    if (!res) return;
    const max = res.steps.length - 1;
    state.stepIdx[state.algo] = Math.max(0, Math.min(max, idx));
    if (state.viewMode === "all") {
      updateActiveHighlightOnly();
      const card = $(`#step-card-${state.stepIdx[state.algo]}`);
      if (card) card.scrollIntoView({ behavior: "smooth", block: "center" });
    } else {
      renderSteps();
    }
  }

  function startPlay() {
    const res = state.results[state.algo];
    if (!res) return;
    if (state.stepIdx[state.algo] >= res.steps.length - 1) {
      state.stepIdx[state.algo] = 0;
      renderSteps();
    }
    state.playing = true;
    els.btnPlay.classList.add("playing");
    els.btnPlayLabel.textContent = "Pause";
    const delay = Number(els.playSpeed.value) || 1600;
    state.playTimer = setInterval(() => {
      const curRes = state.results[state.algo];
      if (!curRes || state.stepIdx[state.algo] >= curRes.steps.length - 1) {
        stopPlay();
        return;
      }
      goToStep(state.stepIdx[state.algo] + 1);
    }, delay);
  }

  function stopPlay() {
    state.playing = false;
    clearInterval(state.playTimer);
    state.playTimer = null;
    els.btnPlay.classList.remove("playing");
    els.btnPlayLabel.textContent = "Play";
  }

  // ================= GUIDE / ORAL EXAM MODAL =================
  let activeGuideTab = "overview";
  function renderGuide() {
    const gd = window.GUIDE_DATA;
    $$(".guide-tab", els.guideModal).forEach(t => {
      t.classList.toggle("active", t.dataset.guideTab === activeGuideTab);
    });

    if (activeGuideTab === "overview") {
      els.guideBody.innerHTML = `
        <div class="data-table-wrap" style="max-height:none;">
          <table class="data-table">
            <thead>
              <tr>
                <th>Algorithm</th>
                <th>Type</th>
                <th>Decrypt?</th>
                <th>Key Size</th>
                <th>Block / Output</th>
                <th>Core Idea</th>
              </tr>
            </thead>
            <tbody>
              ${gd.comparison.map(row => `
                <tr>
                  <td><strong class="mono">${row.algo}</strong></td>
                  <td>${row.type}</td>
                  <td>${row.reversible}</td>
                  <td class="mono small">${row.keySize}</td>
                  <td class="mono small">${row.blockOutput}</td>
                  <td>
                    <div>${row.coreIdea}</div>
                    <div class="ar-note" dir="rtl" style="margin-top:6px;font-size:12.5px;padding:5px 9px;">${row.coreIdeaAr}</div>
                  </td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>`;
    } else if (activeGuideTab === "functions") {
      els.guideBody.innerHTML = gd.functions.map(group => `
        <div>
          <h3 style="margin:0 0 8px;font-size:16px;font-weight:800;">${group.algo} Functions</h3>
          <div class="data-table-wrap" style="max-height:none;">
            <table class="data-table">
              <thead><tr><th>Function / Expression</th><th>What it does (EN)</th></tr></thead>
              <tbody>
                ${group.items.map(it => `
                  <tr>
                    <td style="white-space:nowrap;"><span class="fn-tag">${escapeHtml(it.name)}</span></td>
                    <td>
                      <div>${escapeHtml(it.en)}</div>
                      <div class="ar-note" dir="rtl" style="margin-top:5px;font-size:12.5px;padding:5px 9px;">${escapeHtml(it.ar)}</div>
                    </td>
                  </tr>`).join("")}
              </tbody>
            </table>
          </div>
        </div>`).join("");
    } else {
      els.guideBody.innerHTML = gd.qa.map((item, i) => `
        <div class="qa-card">
          <p class="qa-q">${i + 1}. ${escapeHtml(item.q)}</p>
          <p class="qa-a">${escapeHtml(item.aEn)}</p>
          <p class="ar-note" dir="rtl" style="font-size:13px;padding:7px 11px;">${escapeHtml(item.aAr)}</p>
        </div>`).join("");
    }
  }

  // ================= SWITCH ALGO / RENDER ALL =================
  function switchAlgo(algo) {
    stopPlay();
    state.algo = algo;
    els.html.setAttribute("data-algo", algo);
    $$(".algo-tab").forEach(t => {
      const active = t.dataset.algoTab === algo;
      t.classList.toggle("active", active);
      t.setAttribute("aria-selected", String(active));
    });
    if (!state.results[algo]) computeAlgo(algo);
    renderAll();
  }

  function renderAll() {
    renderInputCard();
    renderSummary();
    renderSteps();
  }

  // ================= INIT & EVENTS =================
  function init() {
    // Apply saved theme & AR preference
    els.html.setAttribute("data-theme", state.theme);
    document.body.classList.toggle("hide-ar", !state.showAr);
    els.btnArToggle.classList.toggle("active", state.showAr);

    // Compute all 3 upfront so switching tabs is instant
    computeAlgo("rsa");
    computeAlgo("des");
    computeAlgo("sha1");
    renderAll();

    // Algo tabs
    $$(".algo-tab").forEach(t => {
      t.addEventListener("click", () => switchAlgo(t.dataset.algoTab));
    });

    // Step toolbar
    els.btnPrev.addEventListener("click", () => { stopPlay(); goToStep(state.stepIdx[state.algo] - 1); });
    els.btnNext.addEventListener("click", () => { stopPlay(); goToStep(state.stepIdx[state.algo] + 1); });
    els.btnPlay.addEventListener("click", () => { state.playing ? stopPlay() : startPlay(); });
    els.playSpeed.addEventListener("change", () => { if (state.playing) { stopPlay(); startPlay(); } });

    els.btnViewMode.addEventListener("click", () => {
      state.viewMode = state.viewMode === "step" ? "all" : "step";
      els.viewModeLabel.textContent = state.viewMode === "step" ? "Show All" : "Step Mode";
      renderSteps();
    });

    // Signature Code button
    els.btnCodeToggle.addEventListener("click", () => {
      state.codeOpen = !state.codeOpen;
      syncCodePanel();
    });
    els.btnCloseCode.addEventListener("click", () => {
      state.codeOpen = false;
      syncCodePanel();
    });
    $$(".code-subtab").forEach(tab => {
      tab.addEventListener("click", () => {
        state.codeView = tab.dataset.codeView;
        $$(".code-subtab").forEach(t => t.classList.toggle("active", t === tab));
        syncCodePanel();
      });
    });
    els.btnCopyCode.addEventListener("click", async () => {
      const code = window.PYTHON_SOURCES[state.algo].code;
      try {
        await navigator.clipboard.writeText(code);
        showToast(`Copied ${window.PYTHON_SOURCES[state.algo].filename}`);
      } catch {
        showToast("Copy failed — select code manually");
      }
    });

    // Theme & AR toggle
    els.btnTheme.addEventListener("click", () => {
      state.theme = state.theme === "light" ? "dark" : "light";
      els.html.setAttribute("data-theme", state.theme);
      localStorage.setItem("ck_theme", state.theme);
    });
    els.btnArToggle.addEventListener("click", () => {
      state.showAr = !state.showAr;
      document.body.classList.toggle("hide-ar", !state.showAr);
      els.btnArToggle.classList.toggle("active", state.showAr);
      localStorage.setItem("ck_ar", state.showAr ? "1" : "0");
    });

    // Guide modal
    els.btnGuide.addEventListener("click", () => {
      els.guideModal.hidden = false;
      renderGuide();
    });
    els.btnCloseGuide.addEventListener("click", () => { els.guideModal.hidden = true; });
    els.guideModal.addEventListener("click", (ev) => {
      if (ev.target === els.guideModal) els.guideModal.hidden = true;
    });
    $$(".guide-tab", els.guideModal).forEach(tab => {
      tab.addEventListener("click", () => {
        activeGuideTab = tab.dataset.guideTab;
        renderGuide();
      });
    });

    // Keyboard shortcuts (ignored while typing in inputs)
    window.addEventListener("keydown", (ev) => {
      const tag = (ev.target && ev.target.tagName) || "";
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (ev.key === "Escape") {
        if (!els.guideModal.hidden) els.guideModal.hidden = true;
        else if (state.codeOpen) { state.codeOpen = false; syncCodePanel(); }
      } else if (ev.key === "ArrowRight") {
        ev.preventDefault(); stopPlay(); goToStep(state.stepIdx[state.algo] + 1);
      } else if (ev.key === "ArrowLeft") {
        ev.preventDefault(); stopPlay(); goToStep(state.stepIdx[state.algo] - 1);
      } else if (ev.key === " ") {
        ev.preventDefault(); state.playing ? stopPlay() : startPlay();
      } else if (ev.key.toLowerCase() === "c") {
        state.codeOpen = !state.codeOpen;
        syncCodePanel();
      }
    });
  }

  init();
})();
