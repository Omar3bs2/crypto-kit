/* =====================================================================
   Algorithm Guide, Function Cheat Sheet & Oral Exam Q&A (EN + AR)
   ===================================================================== */

window.GUIDE_DATA = {
  comparison: [
    {
      algo: "RSA",
      type: "Asymmetric (Public-Key)",
      reversible: "Yes (Encrypt & Decrypt)",
      keySize: "Public (e, n) & Private (d, n)",
      blockOutput: "M < n (mod n arithmetic)",
      coreIdea: "Trapdoor one-way math based on difficulty of factoring n = p * q.",
      coreIdeaAr: "تشفير غير متماثل (مفتاح عام للتشفير وخاص لفك التشفير) يعتمد على صعوبة تحليل الرقم الكبير n إلى p × q."
    },
    {
      algo: "DES",
      type: "Symmetric Block Cipher",
      reversible: "Yes (Same key, reversed K16..K1)",
      keySize: "64-bit input (56-bit effective, 8 parity)",
      blockOutput: "64-bit block (16 hex chars)",
      coreIdea: "16-round Feistel network with permutations, XOR, and non-linear S-Boxes.",
      coreIdeaAr: "تشفير متماثل (نفس المفتاح للتشفير والفك) يعتمد على شبكة Feistel من 16 جولة مع تبديل وضغط عبر S-Boxes."
    },
    {
      algo: "SHA-1",
      type: "Cryptographic Hash Function",
      reversible: "No (One-way — no decryption!)",
      keySize: "No key (uses fixed H0 & K)",
      blockOutput: "160-bit digest (40 hex chars)",
      coreIdea: "Pads message to 512-bit blocks, expands 16->80 words, compresses in 80 rounds.",
      coreIdeaAr: "دالة هاش في اتجاه واحد (مفيش فك تشفير!) بتحول أي رسالة لبصمة ثابتة 160 بت لكشف أي تعديل."
    }
  ],

  functions: [
    {
      algo: "RSA",
      items: [
        { name: "is_prime(num)", en: "Checks primality by testing divisors from 2 up to sqrt(num) using math.isqrt(num).", ar: "بتتأكد إن الرقم أولي (Prime) عن طريق القسمة على الأرقام من 2 لحد الجذر التربيعي للرقم." },
        { name: "n = p * q", en: "Computes modulus n shared by both Public and Private keys.", ar: "حساب الموديلس n اللي بيتشارك في المفتاح العام والخاص." },
        { name: "phi_n = (p - 1) * (q - 1)", en: "Euler's Totient function: counts integers less than n coprime with n.", ar: "دالة أويلر φ(n): عدد الأرقام الأصغر من n والأولية نسبياً معاها." },
        { name: "math.gcd(phi_n, e) == 1", en: "Ensures e and phi(n) are coprime so a modular inverse d exists.", ar: "تأكد إن e و φ(n) مالهمش قاسم مشترك غير 1 عشان نقدر نحسب d." },
        { name: "d = pow(e, -1, phi_n)", en: "Computes modular multiplicative inverse: (e * d) mod phi(n) = 1.", ar: "بتحسب المعكوس الضربي لـ e مود φ(n) بحيث (e × d) mod φ(n) = 1." },
        { name: "C = pow(M, e, n)", en: "Encrypts plaintext M using Public Key PU = {e, n}.", ar: "التشفير: رفع الرسالة M للأس e باقي القسمة على n." },
        { name: "decrypted_M = pow(C, d, n)", en: "Decrypts ciphertext C back to M using Private Key PR = {d, n}.", ar: "فك التشفير: رفع النص المشفر C للأس d باقي القسمة على n." }
      ]
    },
    {
      algo: "DES",
      items: [
        { name: "validate_hex_64(hex_str)", en: "Verifies the input has exactly 16 valid hexadecimal characters (64 bits).", ar: "بتتأكد إن الإدخال 16 حرف Hex فقط (يعني 64 بت بالظبط)." },
        { name: "permute(bit_string, table)", en: "Reorders/selects bits according to a 1-indexed table (PC-1, PC-2, IP, E, P, FP).", ar: "بتعيد ترتيب أو تختار بتات حسب جدول معين (ملاحظة: الجداول 1-indexed عشان كده pos - 1)." },
        { name: "xor_bits(bits_a, bits_b)", en: "Bitwise XOR returning '1' if bits differ, '0' if equal.", ar: "بتعمل XOR بين كل بت والتاني: 1 لو مختلفين و 0 لو متشابهين." },
        { name: "circular_left_shift(bits, n)", en: "Rotates a 28-bit half left by 1 or 2 positions (SHIFT_SCHEDULE).", ar: "تدوير دائري لليسار بمقدار 1 أو 2 بت حسب رقم الجولة." },
        { name: "generate_round_keys_prof()", en: "Applies PC-1 (64->56), splits C/D (28 each), shifts & applies PC-2 (56->48) for K1..K16.", ar: "بتولد الـ 16 مفتاح فرعي (كل مفتاح 48 بت) من المفتاح الأصلي 64 بت." },
        { name: "sbox_substitution_prof()", en: "Splits 48 bits into eight 6-bit chunks; outer bits = row (0..3), middle 4 = col (0..15) -> 32 bits.", ar: "بتقسم الـ 48 بت لـ 8 مجموعات (كل واحدة 6 بت). أول وآخر بت للصف والـ 4 اللي في النص للعمود عشان يطلعوا 4 بت من كل S-box." },
        { name: "des_round_function_prof()", en: "Feistel F(R, K): Expansion E (32->48) -> XOR K -> S-Boxes (48->32) -> P-Box.", ar: "دالة الجولة F: توسعة E، ثم XOR مع المفتاح، ثم S-Boxes، ثم ترتيب P." },
        { name: "des_process_block_prof()", en: "Applies IP, runs 16 Feistel rounds (L=R, R=L^F), swaps R16||L16, applies FP (IP^-1).", ar: "بتنفذ الخوارزمية كاملة على بلوك 64 بت، وفي الآخر تعمل Swap أخير وتطبق FP." },
        { name: "decrypt_prof_bits()", en: "Uses the EXACT same Feistel process, only reversing the round keys (K16..K1)!", ar: "فك التشفير بنفس الخطوات بالظبط لكن بنعكس ترتيب المفاتيح من K16 لـ K1." }
      ]
    },
    {
      algo: "SHA-1",
      items: [
        { name: "to_bin(x, bits=32)", en: "Formats integer x as a zero-padded binary string of specified length.", ar: "بتحول الرقم لتمثيل ثنائي Binary بطول ثابت مع إضافة أصفار على الشمال." },
        { name: "rol(x, n)", en: "32-bit circular left rotate: ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF.", ar: "تدوير دائري لليسار داخل 32 بت مع عمل Mask عشان الرقم ما يكبرش عن 32 بت." },
        { name: "add_mod(*values)", en: "Sums values and truncates to 32 bits (& 0xFFFFFFFF), i.e., addition mod 2^32.", ar: "بتجمع القيم وترجع الناتج الكلي والناتج مقصوص عند 32 بت (mod 2^32)." },
        { name: "f_func(t, B, C, D)", en: "Round-dependent bitwise mixing: Choice (0-19), Parity (20-39), Majority (40-59), Parity (60-79).", ar: "الدالة المنطقية اللي بتتغير كل 20 جولة لزيادة العشوائية والتشتيت (Diffusion/Confusion)." },
        { name: "Padding (Steps 5-7)", en: "Appends '1', pads zeros until length ≡ 448 mod 512, then appends 64-bit original bit length.", ar: "بتضيف بت '1' ثم أصفار لحد 448 mod 512 ثم طول الرسالة الأصلي بالبت في 64 بت عشان الإجمالي يقبل القسمة على 512." },
        { name: "Message Schedule (Step 9)", en: "Expands 16 words to 80 words using W[i] = ROL1(W[i-3] ^ W[i-8] ^ W[i-14] ^ W[i-16]).", ar: "توسيع الـ 16 كلمة لـ 80 كلمة عشان كل جولة من الـ 80 تستخدم كلمة مختلفة." },
        { name: "Compression Loop (Steps 11-12)", en: "Updates A,B,C,D,E for 80 rounds, then adds them back into h0..h4 mod 2^32.", ar: "80 جولة تحديث للمتغيرات A..E وبعدين جمعهم على القيم الابتدائية h0..h4." }
      ]
    }
  ],

  qa: [
    {
      q: "Why doesn't SHA-1 have decryption? (ليه SHA-1 مالوش Decrypt؟)",
      aEn: "SHA-1 is a one-way cryptographic hash function, not encryption. It intentionally loses information during modular additions and compression so any input size maps to a fixed 160-bit digest. It is used for integrity verification, not confidentiality.",
      aAr: "لإن SHA-1 دالة Hash في اتجاه واحد مش تشفير؛ بتضغط أي رسالة لحجم ثابت (160 بت) وفي خطوات بتضيع معلومات زي الجمع mod 2^32، وبالتالي مستحيل نرجع الرسالة الأصلية. هدفها التأكد إن الرسالة ما اتعدلتش (Integrity)."
    },
    {
      q: "How does DES decryption work with the exact same function? (إزاي DES بيفك التشفير بنفس الفانكشن؟)",
      aEn: "Because DES uses a Feistel structure! At each round L_i = R_{i-1} and R_i = L_{i-1} XOR F(R_{i-1}, K_i). Because XOR is its own inverse, reversing the round keys (K16..K1) and doing the final swap undoes every round without ever inverting F or the S-Boxes.",
      aAr: "بسبب هيكل شبكة Feistel! خاصية الـ XOR إنك لو طبقتها مرتين ترجع الأصل، فبنعكس ترتيب المفاتيح بس (K16 لـ K1) ونستخدم نفس الدالة بالظبط حتى بدون ما نعكس الـ S-Boxes."
    },
    {
      q: "Why does DES take a 64-bit key but only use 56 bits? (ليه المفتاح 64 بت والفعلي 56 بس؟)",
      aEn: "Every 8th bit (positions 8, 16, 24, 32, 40, 48, 56, 64) is a parity bit for error detection. PC-1 drops those 8 bits, leaving 56 effective key bits split into C0 (28) and D0 (28).",
      aAr: "عشان كل بت رقم 8 هو Parity bit لاكتشاف الأخطاء. جدول PC-1 بيشيل الـ 8 بتات دول ويتبقى 56 بت فعليين."
    },
    {
      q: "In DES S-Boxes, how do 6 bits become 4 bits? (إزاي الـ 6 بت بيطلعوا 4 بت من الـ S-Box؟)",
      aEn: "The first and last bits (b0 b5) select the row (0 to 3). The middle four bits (b1 b2 b3 b4) select the column (0 to 15). The table value (0..15) is formatted as 4 binary bits.",
      aAr: "أول بت وآخر بت بيحددوا رقم الصف (من 0 لـ 3)، والـ 4 بتات اللي في النص بيحددوا رقم العمود (من 0 لـ 15)، والقيمة اللي جوه الجدول بتتحول لـ 4 بت Binary."
    },
    {
      q: "In RSA, why must M < n and gcd(phi(n), e) = 1?",
      aEn: "M must be less than n because all math happens modulo n; if M >= n, decrypting recovers M mod n instead of M. And gcd(phi(n), e) = 1 is required so the modular inverse d = e^-1 mod phi(n) exists uniquely.",
      aAr: "لازم M < n لإن كل الحسابات mod n فلو كانت أكبر هيرجع الباقي مش الرسالة الأصلية. ولازم gcd(φ(n), e) = 1 عشان نضمن وجود المعكوس الضربي d."
    },
    {
      q: "In RSA, what is the role of is_prime and p != q?",
      aEn: "Both p and q must be distinct primes so that Euler's totient formula phi(n) = (p-1)(q-1) is valid and so factoring n back into p and q is hard.",
      aAr: "لازم p و q يكونوا أرقام أولية ومختلفة عشان قانون أويلر (p-1)(q-1) يشتغل صح وتكون المسألة آمنة."
    },
    {
      q: "In SHA-1, why do we pad to 448 mod 512 instead of 512?",
      aEn: "We reserve the last 64 bits of the final 512-bit chunk to store the original message length in bits (448 + 64 = 512). This prevents length-ambiguity attacks (Merkle-Damgard strengthening).",
      aAr: "عشان نسيب آخر 64 بت في آخر Chunk نخزن فيهم طول الرسالة الأصلي بالبت (448 + 64 = 512 بت)."
    },
    {
      q: "What is the purpose of MASK = 0xFFFFFFFF in SHA-1?",
      aEn: "Python integers have arbitrary precision (unlimited bits). Bitwise AND with 0xFFFFFFFF keeps every value strictly unsigned 32-bit, simulating overflow modulo 2^32.",
      aAr: "الأرقام في Python مالهاش حد أقصى للبتات، فبنعمل & 0xFFFFFFFF عشان نجبر كل العمليات تفضل جوه 32 بت بالظبط."
    },
    {
      q: "What is the difference between Encryption and Hashing?",
      aEn: "Encryption (RSA, DES) is reversible with a key and protects Confidentiality. Hashing (SHA-1) is one-way with no key and protects Integrity.",
      aAr: "التشفير (RSA و DES) بيتفك بمفتاح وهدفه السرية (Confidentiality)، أما الـ Hashing (SHA-1) في اتجاه واحد بدون مفتاح وهدفه سلامة البيانات (Integrity)."
    }
  ]
};
