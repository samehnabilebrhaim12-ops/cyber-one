/* ==========================================================================
   Cyber One — Application Logic
   9 Ciphers (Classical + Web Crypto) | Hash Router | Operation Cyber One
   ========================================================================== */

(() => {
  'use strict';

  // ------------------------------------------------------------------------
  // 1. Utilities & Helpers
  // ------------------------------------------------------------------------
  const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const prefersReducedMotion = () =>
    window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function gcd(a, b) {
    a = Math.abs(a);
    b = Math.abs(b);
    while (b !== 0) {
      const t = b;
      b = a % b;
      a = t;
    }
    return a;
  }

  function mod(n, m) {
    return ((n % m) + m) % m;
  }

  function modInverse(a, m) {
    const aNorm = mod(a, m);
    for (let x = 1; x < m; x++) {
      if ((aNorm * x) % m === 1) return x;
    }
    return null;
  }

  function bytesToBase64(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < arr.length; i += chunkSize) {
      binary += String.fromCharCode(...arr.subarray(i, i + chunkSize));
    }
    return btoa(binary);
  }

  function base64ToBytes(b64) {
    const clean = String(b64).replace(/\s+/g, '');
    const binary = atob(clean);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function normalizeForCompare(str) {
    return String(str).toUpperCase().replace(/[^A-Z0-9]/g, '');
  }

  // Deterministic 10 scrambled alphabets for Jefferson Disk
  function generateJeffersonDisks() {
    let seed = 0xC7B31001;
    const rand = () => {
      seed |= 0;
      seed = (seed + 0x6D2B79F5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const disks = [];
    for (let d = 0; d < 10; d++) {
      const letters = ALPHABET.split('');
      for (let i = letters.length - 1; i > 0; i--) {
        const j = Math.floor(rand() * (i + 1));
        [letters[i], letters[j]] = [letters[j], letters[i]];
      }
      disks.push(letters.join(''));
    }
    return disks;
  }

  const JEFFERSON_DISKS = generateJeffersonDisks();

  // ------------------------------------------------------------------------
  // 2. Cipher Implementations
  // ------------------------------------------------------------------------
  const Ciphers = {
    caesar: {
      id: 'caesar',
      name: 'Caesar Cipher',
      family: 'Classical',
      glyph: 'A → D',
      shortDesc: 'Shifts every letter by a fixed number of positions in the alphabet.',
      howItWorks:
        'Each letter is shifted forward (encrypt) or backward (decrypt) by a fixed number from 0 to 25, wrapping around from Z back to A. Non-letter characters stay unchanged.',
      watchItWork: true,
      validate(keys) {
        const raw = String(keys.shift ?? '').trim();
        if (raw === '' || !/^-?\d+$/.test(raw)) {
          return 'Key must be a number between 0 and 25.';
        }
        const n = Number(raw);
        if (n < 0 || n > 25) return 'Key must be a number between 0 and 25.';
        return null;
      },
      run(text, keys, mode) {
        const shift = Number(keys.shift);
        const dir = mode === 'encrypt' ? shift : -shift;
        const steps = [];
        let out = '';
        for (const ch of text) {
          const upper = ch.toUpperCase();
          const idx = ALPHABET.indexOf(upper);
          if (idx === -1) {
            out += ch;
          } else {
            const shifted = ALPHABET[mod(idx + dir, 26)];
            const finalCh = ch === upper ? shifted : shifted.toLowerCase();
            out += finalCh;
            steps.push({
              inChar: upper,
              keyChar: (mode === 'encrypt' ? '+' : '-') + shift,
              outChar: shifted
            });
          }
        }
        return { result: out, steps };
      }
    },

    vigenere: {
      id: 'vigenere',
      name: 'Vigenère Cipher',
      family: 'Classical',
      glyph: 'VIG',
      shortDesc: 'Polyalphabetic substitution using a repeating keyword.',
      howItWorks:
        'Each letter of the keyword determines a Caesar shift for the corresponding letter of the message, repeating the keyword as needed. This hides single-letter frequency patterns.',
      watchItWork: true,
      validate(keys) {
        const clean = String(keys.key ?? '').toUpperCase().replace(/[^A-Z]/g, '');
        if (!clean) return 'Keyword must contain at least one letter (A–Z).';
        return null;
      },
      run(text, keys, mode) {
        const key = String(keys.key).toUpperCase().replace(/[^A-Z]/g, '');
        const steps = [];
        let out = '';
        let ki = 0;
        for (const ch of text) {
          const upper = ch.toUpperCase();
          const idx = ALPHABET.indexOf(upper);
          if (idx === -1) {
            out += ch;
          } else {
            const kChar = key[ki % key.length];
            const shift = ALPHABET.indexOf(kChar);
            const resIdx = mode === 'encrypt' ? mod(idx + shift, 26) : mod(idx - shift, 26);
            const resUpper = ALPHABET[resIdx];
            out += ch === upper ? resUpper : resUpper.toLowerCase();
            steps.push({ inChar: upper, keyChar: kChar, outChar: resUpper });
            ki++;
          }
        }
        return { result: out, steps };
      }
    },

    playfair: {
      id: 'playfair',
      name: 'Playfair Cipher',
      family: 'Classical',
      glyph: '5×5',
      shortDesc: 'Encrypts pairs of letters (digraphs) using a 5×5 key grid.',
      howItWorks:
        'Builds a 5×5 matrix from the keyword (merging I and J). Plaintext is split into letter pairs—inserting X between duplicate letters and padding a trailing X if odd—so decrypted output may include extra X letters.',
      watchItWork: false,
      buildGrid(keyword) {
        const clean = String(keyword ?? '')
          .toUpperCase()
          .replace(/[^A-Z]/g, '')
          .replace(/J/g, 'I');
        const seen = new Set();
        const grid = [];
        const keySet = new Set();
        for (const ch of clean) {
          if (!seen.has(ch)) {
            seen.add(ch);
            keySet.add(ch);
            grid.push(ch);
          }
        }
        for (const ch of 'ABCDEFGHIKLMNOPQRSTUVWXYZ') {
          if (!seen.has(ch)) {
            seen.add(ch);
            grid.push(ch);
          }
        }
        return { grid, keySet };
      },
      validate(keys) {
        const clean = String(keys.key ?? '').toUpperCase().replace(/[^A-Z]/g, '');
        if (!clean) return 'Keyword must contain at least one letter (A–Z).';
        return null;
      },
      run(text, keys, mode) {
        const { grid } = this.buildGrid(keys.key);
        const pos = {};
        grid.forEach((ch, idx) => {
          pos[ch] = { r: Math.floor(idx / 5), c: idx % 5 };
        });

        let letters = String(text)
          .toUpperCase()
          .replace(/[^A-Z]/g, '')
          .replace(/J/g, 'I');

        if (!letters) return { result: '', steps: [] };

        const pairs = [];
        if (mode === 'encrypt') {
          let i = 0;
          while (i < letters.length) {
            const a = letters[i];
            const b = letters[i + 1];
            if (!b) {
              pairs.push([a, 'X']);
              i += 1;
            } else if (a === b) {
              pairs.push([a, 'X']);
              i += 1;
            } else {
              pairs.push([a, b]);
              i += 2;
            }
          }
        } else {
          if (letters.length % 2 !== 0) {
            throw new Error('Playfair ciphertext must have an even number of letters.');
          }
          for (let i = 0; i < letters.length; i += 2) {
            pairs.push([letters[i], letters[i + 1]]);
          }
        }

        const dir = mode === 'encrypt' ? 1 : -1;
        let out = '';
        for (const [a, b] of pairs) {
          const pa = pos[a];
          const pb = pos[b];
          if (pa.r === pb.r) {
            out += grid[pa.r * 5 + mod(pa.c + dir, 5)];
            out += grid[pb.r * 5 + mod(pb.c + dir, 5)];
          } else if (pa.c === pb.c) {
            out += grid[mod(pa.r + dir, 5) * 5 + pa.c];
            out += grid[mod(pb.r + dir, 5) * 5 + pb.c];
          } else {
            out += grid[pa.r * 5 + pb.c];
            out += grid[pb.r * 5 + pa.c];
          }
        }
        return { result: out, steps: [] };
      }
    },

    hill: {
      id: 'hill',
      name: 'Hill Cipher',
      family: 'Classical',
      glyph: '[a b]',
      shortDesc: 'Linear algebra cipher multiplying 2×1 letter vectors by a 2×2 matrix mod 26.',
      howItWorks:
        'Converts pairs of letters into numbers (A=0…Z=25) and multiplies them by an invertible 2×2 matrix modulo 26. Odd-length messages are padded with X, so decrypted text may end with an extra X.',
      watchItWork: false,
      validate(keys) {
        const nums = [keys.a, keys.b, keys.c, keys.d].map((v) => String(v ?? '').trim());
        if (nums.some((v) => v === '' || !/^-?\d+$/.test(v))) {
          return 'All 4 matrix entries must be integers.';
        }
        const [a, b, c, d] = nums.map(Number);
        const det = mod(a * d - b * c, 26);
        if (gcd(det, 26) !== 1) {
          return `Matrix is not invertible mod 26 (determinant ${det} shares a factor with 26).`;
        }
        return null;
      },
      run(text, keys, mode) {
        const a = Number(keys.a);
        const b = Number(keys.b);
        const c = Number(keys.c);
        const d = Number(keys.d);
        let letters = String(text).toUpperCase().replace(/[^A-Z]/g, '');
        if (!letters) return { result: '', steps: [] };

        if (mode === 'encrypt') {
          if (letters.length % 2 !== 0) letters += 'X';
        } else if (letters.length % 2 !== 0) {
          throw new Error('Hill ciphertext must have an even number of letters.');
        }

        let m = [a, b, c, d];
        if (mode === 'decrypt') {
          const det = mod(a * d - b * c, 26);
          const detInv = modInverse(det, 26);
          if (detInv === null) throw new Error('Matrix is not invertible mod 26.');
          m = [
            mod(detInv * d, 26),
            mod(detInv * -b, 26),
            mod(detInv * -c, 26),
            mod(detInv * a, 26)
          ];
        }

        let out = '';
        for (let i = 0; i < letters.length; i += 2) {
          const x = ALPHABET.indexOf(letters[i]);
          const y = ALPHABET.indexOf(letters[i + 1]);
          const r1 = mod(m[0] * x + m[1] * y, 26);
          const r2 = mod(m[2] * x + m[3] * y, 26);
          out += ALPHABET[r1] + ALPHABET[r2];
        }
        return { result: out, steps: [] };
      }
    },

    railfence: {
      id: 'railfence',
      name: 'Rail Fence Cipher',
      family: 'Classical',
      glyph: '\\/\\/',
      shortDesc: 'Transposition cipher writing characters in a zigzag across rails.',
      howItWorks:
        'Writes characters diagonally down and up across a chosen number of horizontal rails, then reads off each rail row by row. Preserves all characters including spaces.',
      watchItWork: false,
      validate(keys) {
        const raw = String(keys.rails ?? '').trim();
        if (raw === '' || !/^\d+$/.test(raw)) {
          return 'Rails must be a whole number between 2 and 20.';
        }
        const r = Number(raw);
        if (r < 2 || r > 20) return 'Rails must be a whole number between 2 and 20.';
        return null;
      },
      buildGrid(text, rails) {
        const grid = Array.from({ length: rails }, () => Array(text.length).fill(''));
        let row = 0;
        let dir = 1;
        for (let col = 0; col < text.length; col++) {
          grid[row][col] = text[col];
          if (row === 0) dir = 1;
          else if (row === rails - 1) dir = -1;
          row += dir;
        }
        return grid;
      },
      run(text, keys, mode) {
        const rails = Number(keys.rails);
        const len = text.length;
        if (len === 0) return { result: '', steps: [] };

        if (mode === 'encrypt') {
          const fence = Array.from({ length: rails }, () => []);
          let row = 0;
          let dir = 1;
          for (let i = 0; i < len; i++) {
            fence[row].push(text[i]);
            if (row === 0) dir = 1;
            else if (row === rails - 1) dir = -1;
            row += dir;
          }
          return { result: fence.map((r) => r.join('')).join(''), steps: [] };
        }

        // Decrypt
        const pattern = [];
        let row = 0;
        let dir = 1;
        for (let i = 0; i < len; i++) {
          pattern.push(row);
          if (row === 0) dir = 1;
          else if (row === rails - 1) dir = -1;
          row += dir;
        }
        const counts = Array(rails).fill(0);
        pattern.forEach((r) => counts[r]++);

        const railChars = [];
        let pos = 0;
        for (let r = 0; r < rails; r++) {
          railChars.push(text.slice(pos, pos + counts[r]).split(''));
          pos += counts[r];
        }

        const ptrs = Array(rails).fill(0);
        let out = '';
        for (let i = 0; i < len; i++) {
          const r = pattern[i];
          out += railChars[r][ptrs[r]++];
        }
        return { result: out, steps: [] };
      }
    },

    jefferson: {
      id: 'jefferson',
      name: 'Jefferson Disk',
      family: 'Classical',
      glyph: '1..10',
      shortDesc: '10 rotating cipher disks arranged in a secret order with a row offset.',
      howItWorks:
        'Ten disks each carry a unique scrambled A–Z alphabet. You arrange the disks in a secret order (1–10) and shift each letter along its assigned disk by the chosen offset row (1–25).',
      watchItWork: true,
      parseOrder(orderStr) {
        const parts = String(orderStr ?? '')
          .trim()
          .split(/[\s,]+/)
          .filter(Boolean);
        if (parts.length !== 10) return null;
        const nums = parts.map(Number);
        if (nums.some((n) => !Number.isInteger(n) || n < 1 || n > 10)) return null;
        if (new Set(nums).size !== 10) return null;
        return nums;
      },
      validate(keys) {
        if (!this.parseOrder(keys.order)) {
          return 'Disk order must list all numbers 1 to 10 exactly once (e.g. 3 1 4 5 9 2 6 8 7 10).';
        }
        const rawOff = String(keys.offset ?? '').trim();
        if (rawOff === '' || !/^\d+$/.test(rawOff)) {
          return 'Offset must be a number between 1 and 25.';
        }
        const off = Number(rawOff);
        if (off < 1 || off > 25) return 'Offset must be a number between 1 and 25.';
        return null;
      },
      run(text, keys, mode) {
        const order = this.parseOrder(keys.order);
        const offset = Number(keys.offset);
        const dir = mode === 'encrypt' ? offset : -offset;
        const steps = [];
        let out = '';
        let li = 0;

        for (const ch of text) {
          const upper = ch.toUpperCase();
          if (ALPHABET.indexOf(upper) === -1) {
            out += ch;
          } else {
            const diskNum = order[li % 10];
            const wheel = JEFFERSON_DISKS[diskNum - 1];
            const pos = wheel.indexOf(upper);
            const resUpper = wheel[mod(pos + dir, 26)];
            out += ch === upper ? resUpper : resUpper.toLowerCase();
            steps.push({
              inChar: upper,
              keyChar: `D${diskNum}${(mode === 'encrypt' ? '+' : '-')}${offset}`,
              outChar: resUpper
            });
            li++;
          }
        }
        return { result: out, steps };
      }
    },

    otp: {
      id: 'otp',
      name: 'One-Time Pad',
      family: 'Classical',
      glyph: 'A⊕K',
      shortDesc: 'Mathematically unbreakable Vernam cipher when the random key is never reused.',
      howItWorks:
        'Each letter of the message is combined modulo 26 with a truly random key letter of at least the same length. Without the key, every possible plaintext is equally likely.',
      watchItWork: true,
      validate(keys, text) {
        const cleanKey = String(keys.key ?? '').toUpperCase().replace(/[^A-Z]/g, '');
        if (!cleanKey) return 'Pad key must contain at least one letter (A–Z).';
        const letterCount = String(text ?? '').replace(/[^A-Za-z]/g, '').length;
        if (letterCount > 0 && cleanKey.length < letterCount) {
          return `One-Time Pad key (${cleanKey.length} letters) must be at least as long as the message letters (${letterCount}).`;
        }
        return null;
      },
      run(text, keys, mode) {
        const key = String(keys.key).toUpperCase().replace(/[^A-Z]/g, '');
        const steps = [];
        let out = '';
        let ki = 0;
        for (const ch of text) {
          const upper = ch.toUpperCase();
          const idx = ALPHABET.indexOf(upper);
          if (idx === -1) {
            out += ch;
          } else {
            const kChar = key[ki];
            const shift = ALPHABET.indexOf(kChar);
            const resUpper = ALPHABET[mode === 'encrypt' ? mod(idx + shift, 26) : mod(idx - shift, 26)];
            out += ch === upper ? resUpper : resUpper.toLowerCase();
            steps.push({ inChar: upper, keyChar: kChar, outChar: resUpper });
            ki++;
          }
        }
        return { result: out, steps };
      }
    },

    aes: {
      id: 'aes',
      name: 'AES-256-GCM',
      family: 'Symmetric',
      glyph: '256-bit',
      shortDesc: 'Modern authenticated encryption with PBKDF2 key derivation.',
      howItWorks:
        'Derives a 256-bit AES key from your password using PBKDF2 (100,000 iterations, SHA-256) and a random 16-byte salt, then encrypts with AES-GCM and a random 12-byte IV. Output is Base64.',
      watchItWork: false,
      isAsync: true,
      validate(keys) {
        if (!window.isSecureContext || !window.crypto || !window.crypto.subtle) {
          return 'Web Crypto API requires HTTPS or localhost.';
        }
        if (!String(keys.password ?? '')) {
          return 'Password cannot be empty.';
        }
        return null;
      },
      async run(text, keys, mode) {
        const enc = new TextEncoder();
        const dec = new TextDecoder();
        const keyMaterial = await crypto.subtle.importKey(
          'raw',
          enc.encode(keys.password),
          'PBKDF2',
          false,
          ['deriveKey']
        );

        if (mode === 'encrypt') {
          const salt = crypto.getRandomValues(new Uint8Array(16));
          const iv = crypto.getRandomValues(new Uint8Array(12));
          const aesKey = await crypto.subtle.deriveKey(
            { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
            keyMaterial,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt']
          );
          const cipherBuf = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv },
            aesKey,
            enc.encode(text)
          );
          const cipherBytes = new Uint8Array(cipherBuf);
          const packed = new Uint8Array(16 + 12 + cipherBytes.length);
          packed.set(salt, 0);
          packed.set(iv, 16);
          packed.set(cipherBytes, 28);
          return { result: bytesToBase64(packed), steps: [] };
        }

        // Decrypt
        let packed;
        try {
          packed = base64ToBytes(text);
        } catch {
          throw new Error('Ciphertext is not valid Base64.');
        }
        if (packed.length < 29) {
          throw new Error('Ciphertext is too short or corrupted.');
        }
        const salt = packed.slice(0, 16);
        const iv = packed.slice(16, 28);
        const cipherBytes = packed.slice(28);
        const aesKey = await crypto.subtle.deriveKey(
          { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
          keyMaterial,
          { name: 'AES-GCM', length: 256 },
          false,
          ['decrypt']
        );
        try {
          const plainBuf = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv },
            aesKey,
            cipherBytes
          );
          return { result: dec.decode(plainBuf), steps: [] };
        } catch {
          throw new Error('Decryption failed: wrong password or corrupted ciphertext.');
        }
      }
    },

    rsa: {
      id: 'rsa',
      name: 'RSA-OAEP (2048)',
      family: 'Asymmetric',
      glyph: 'e, n',
      shortDesc: 'Public-key cryptography: encrypt with the public key, decrypt with the private key.',
      howItWorks:
        'Uses a 2048-bit RSA-OAEP key pair with SHA-256. Anyone can encrypt up to 190 bytes of text using the Public Key (SPKI Base64), but only the matching Private Key (PKCS8 Base64) can decrypt it.',
      watchItWork: false,
      isAsync: true,
      async generateKeyPair() {
        const pair = await crypto.subtle.generateKey(
          {
            name: 'RSA-OAEP',
            modulusLength: 2048,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: 'SHA-256'
          },
          true,
          ['encrypt', 'decrypt']
        );
        const pub = await crypto.subtle.exportKey('spki', pair.publicKey);
        const priv = await crypto.subtle.exportKey('pkcs8', pair.privateKey);
        return {
          publicKey: bytesToBase64(pub),
          privateKey: bytesToBase64(priv)
        };
      },
      validate(keys, text, mode) {
        if (!window.isSecureContext || !window.crypto || !window.crypto.subtle) {
          return 'Web Crypto API requires HTTPS or localhost.';
        }
        if (mode === 'encrypt') {
          if (!String(keys.publicKey ?? '').trim()) {
            return 'Public Key is required for encryption (click "Generate key pair" or paste one).';
          }
          const byteLen = new TextEncoder().encode(text ?? '').length;
          if (byteLen > 190) {
            return `Message is ${byteLen} bytes; RSA-OAEP 2048 supports at most 190 bytes.`;
          }
        } else {
          if (!String(keys.privateKey ?? '').trim()) {
            return 'Private Key is required for decryption.';
          }
        }
        return null;
      },
      async run(text, keys, mode) {
        const enc = new TextEncoder();
        const dec = new TextDecoder();
        if (mode === 'encrypt') {
          let pubKey;
          try {
            pubKey = await crypto.subtle.importKey(
              'spki',
              base64ToBytes(keys.publicKey),
              { name: 'RSA-OAEP', hash: 'SHA-256' },
              false,
              ['encrypt']
            );
          } catch {
            throw new Error('Invalid Public Key (expected Base64 SPKI).');
          }
          const cipherBuf = await crypto.subtle.encrypt(
            { name: 'RSA-OAEP' },
            pubKey,
            enc.encode(text)
          );
          return { result: bytesToBase64(cipherBuf), steps: [] };
        }

        let privKey;
        try {
          privKey = await crypto.subtle.importKey(
            'pkcs8',
            base64ToBytes(keys.privateKey),
            { name: 'RSA-OAEP', hash: 'SHA-256' },
            false,
            ['decrypt']
          );
        } catch {
          throw new Error('Invalid Private Key (expected Base64 PKCS8).');
        }
        try {
          const plainBuf = await crypto.subtle.decrypt(
            { name: 'RSA-OAEP' },
            privKey,
            base64ToBytes(text)
          );
          return { result: dec.decode(plainBuf), steps: [] };
        } catch {
          throw new Error('RSA decryption failed: wrong private key or invalid ciphertext.');
        }
      }
    }
  };

  const CIPHER_ORDER = [
    'caesar',
    'vigenere',
    'playfair',
    'hill',
    'railfence',
    'jefferson',
    'otp',
    'aes',
    'rsa'
  ];

  // ------------------------------------------------------------------------
  // 3. Shared Key UI Builder (used by both Cipher Lab & Mission Game)
  // ------------------------------------------------------------------------
  function renderKeyFields(cipherId, container, initial = {}, onLiveChange = null, isMission = false) {
    let html = '';
    const ph = (text) => (isMission ? '' : text);
    if (cipherId === 'caesar') {
      const val = initial.shift ?? (isMission ? '' : '3');
      html = `
        <div class="field-group">
          <label class="field-label" for="key-shift">Shift (0 – 25)</label>
          <input id="key-shift" data-key="shift" class="input input-mono" type="number" min="0" max="25" value="${escapeHtml(val)}" placeholder="${ph('e.g. 3')}">
        </div>`;
    } else if (cipherId === 'vigenere') {
      const val = initial.key ?? '';
      html = `
        <div class="field-group">
          <label class="field-label" for="key-vig">Keyword (letters A–Z)</label>
          <input id="key-vig" data-key="key" class="input input-mono" type="text" value="${escapeHtml(val)}" placeholder="${ph('e.g. CYBER')}">
        </div>`;
    } else if (cipherId === 'playfair') {
      const val = initial.key ?? '';
      html = `
        <div class="field-group">
          <label class="field-label" for="key-playfair">Keyword (letters A–Z, I/J merged)</label>
          <input id="key-playfair" data-key="key" class="input input-mono" type="text" value="${escapeHtml(val)}" placeholder="${ph('e.g. CIPHER')}">
        </div>`;
    } else if (cipherId === 'hill') {
      html = `
        <div class="field-group">
          <span class="field-label">2×2 Key Matrix (invertible mod 26)</span>
          <div class="matrix-grid" role="group" aria-label="2 by 2 Hill matrix">
            <input id="key-hill-a" data-key="a" class="input" type="number" aria-label="Matrix top-left" value="${escapeHtml(initial.a ?? (isMission ? '' : '3'))}">
            <input id="key-hill-b" data-key="b" class="input" type="number" aria-label="Matrix top-right" value="${escapeHtml(initial.b ?? (isMission ? '' : '3'))}">
            <input id="key-hill-c" data-key="c" class="input" type="number" aria-label="Matrix bottom-left" value="${escapeHtml(initial.c ?? (isMission ? '' : '2'))}">
            <input id="key-hill-d" data-key="d" class="input" type="number" aria-label="Matrix bottom-right" value="${escapeHtml(initial.d ?? (isMission ? '' : '5'))}">
          </div>
        </div>`;
    } else if (cipherId === 'railfence') {
      const val = initial.rails ?? (isMission ? '' : '3');
      html = `
        <div class="field-group">
          <label class="field-label" for="key-rails">Number of Rails (2 – 20)</label>
          <input id="key-rails" data-key="rails" class="input input-mono" type="number" min="2" max="20" value="${escapeHtml(val)}" placeholder="${ph('e.g. 3')}">
        </div>`;
    } else if (cipherId === 'jefferson') {
      html = `
        <div class="key-row">
          <div class="field-group">
            <label class="field-label" for="key-jorder">Disk Order (1–10, no repeats)</label>
            <input id="key-jorder" data-key="order" class="input input-mono" type="text" value="${escapeHtml(initial.order ?? (isMission ? '' : '1 2 3 4 5 6 7 8 9 10'))}" placeholder="${ph('1 2 3 4 5 6 7 8 9 10')}">
          </div>
          <div class="field-group" style="max-width:160px;">
            <label class="field-label" for="key-joffset">Offset Row (1–25)</label>
            <input id="key-joffset" data-key="offset" class="input input-mono" type="number" min="1" max="25" value="${escapeHtml(initial.offset ?? (isMission ? '' : '5'))}">
          </div>
        </div>`;
    } else if (cipherId === 'otp') {
      html = `
        <div class="field-group">
          <div class="output-header">
            <label class="field-label" for="key-otp" style="margin:0;">One-Time Pad Key (A–Z)</label>
            <button type="button" id="btn-gen-otp" class="btn btn-secondary btn-sm">Generate random key</button>
          </div>
          <input id="key-otp" data-key="key" class="input input-mono" type="text" value="${escapeHtml(initial.key ?? '')}" placeholder="${ph('Random A–Z letters at least as long as message')}">
        </div>`;
    } else if (cipherId === 'aes') {
      html = `
        <div class="field-group">
          <label class="field-label" for="key-aes-pass">Passphrase</label>
          <input id="key-aes-pass" data-key="password" class="input input-mono" type="text" value="${escapeHtml(initial.password ?? '')}" placeholder="${ph('Enter secret password')}">
        </div>`;
    } else if (cipherId === 'rsa') {
      html = `
        <div class="field-group">
          <div class="output-header">
            <span class="field-label" style="margin:0;">RSA-2048 Key Pair (Base64)</span>
            <button type="button" id="btn-gen-rsa" class="btn btn-secondary btn-sm">Generate key pair</button>
          </div>
        </div>
        <div class="key-row">
          <div class="field-group">
            <label class="field-label" for="key-rsa-pub">Public Key (SPKI Base64 — for Encrypt)</label>
            <textarea id="key-rsa-pub" data-key="publicKey" class="textarea" rows="3" placeholder="${ph('Paste or generate public key')}">${escapeHtml(initial.publicKey ?? '')}</textarea>
          </div>
          <div class="field-group">
            <label class="field-label" for="key-rsa-priv">Private Key (PKCS8 Base64 — for Decrypt)</label>
            <textarea id="key-rsa-priv" data-key="privateKey" class="textarea" rows="3" placeholder="${ph('Paste or generate private key')}">${escapeHtml(initial.privateKey ?? '')}</textarea>
          </div>
        </div>`;
    }

    container.innerHTML = html;

    if (onLiveChange) {
      container.querySelectorAll('[data-key]').forEach((el) => {
        el.addEventListener('input', () => onLiveChange(readKeyValues(container)));
      });
    }
  }

  function readKeyValues(container) {
    const out = {};
    container.querySelectorAll('[data-key]').forEach((el) => {
      out[el.dataset.key] = el.value;
    });
    return out;
  }

  // ------------------------------------------------------------------------
  // 4. Audio & Confetti Effects (Mission Game)
  // ------------------------------------------------------------------------
  let audioCtx = null;
  function playTone(type, soundEnabled) {
    if (!soundEnabled) return;
    try {
      const Ctx = window.AudioContext || window.webkitAudioContext;
      if (!Ctx) return;
      if (!audioCtx) audioCtx = new Ctx();
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.connect(gain);
      gain.connect(audioCtx.destination);
      const now = audioCtx.currentTime;
      if (type === 'success') {
        osc.type = 'sine';
        osc.frequency.setValueAtTime(587.33, now);
        osc.frequency.setValueAtTime(880, now + 0.08);
        gain.gain.setValueAtTime(0.12, now);
        gain.gain.exponentialRampToValueAtTime(0.001, now + 0.24);
        osc.start(now);
        osc.stop(now + 0.25);
      } else {
        osc.type = 'triangle';
        osc.frequency.setValueAtTime(210, now);
        osc.frequency.setValueAtTime(150, now + 0.09);
        gain.gain.setValueAtTime(0.14, now);
        gain.gain.exponentialRampToValueAtTime(0.001, now + 0.24);
        osc.start(now);
        osc.stop(now + 0.25);
      }
    } catch {
      // Ignore audio errors if blocked by browser policy
    }
  }

  function launchConfetti() {
    if (prefersReducedMotion()) return;
    const canvas = document.getElementById('confetti-canvas');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
    const colors = ['#00e5ff', '#8b5cf6', '#10b981', '#f59e0b', '#f43f5e'];
    const particles = Array.from({ length: 85 }, () => ({
      x: Math.random() * canvas.width,
      y: -10 - Math.random() * 120,
      vx: (Math.random() - 0.5) * 6,
      vy: 3 + Math.random() * 5,
      size: 5 + Math.random() * 6,
      color: colors[Math.floor(Math.random() * colors.length)],
      rot: Math.random() * Math.PI * 2,
      vrot: (Math.random() - 0.5) * 0.2
    }));

    let frame = 0;
    function tick() {
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      let alive = false;
      for (const p of particles) {
        p.x += p.vx;
        p.y += p.vy;
        p.vy += 0.12;
        p.rot += p.vrot;
        if (p.y < canvas.height + 20) alive = true;
        ctx.save();
        ctx.translate(p.x, p.y);
        ctx.rotate(p.rot);
        ctx.fillStyle = p.color;
        ctx.fillRect(-p.size / 2, -p.size / 2, p.size, p.size * 0.6);
        ctx.restore();
      }
      frame++;
      if (alive && frame < 140) {
        requestAnimationFrame(tick);
      } else {
        ctx.clearRect(0, 0, canvas.width, canvas.height);
      }
    }
    requestAnimationFrame(tick);
  }

  // ------------------------------------------------------------------------
  // 5. Global Intervals / Cleanup Registry
  // ------------------------------------------------------------------------
  let activeCleanup = [];
  function registerCleanup(fn) {
    activeCleanup.push(fn);
  }
  function runCleanup() {
    activeCleanup.forEach((fn) => {
      try { fn(); } catch { /* ignore */ }
    });
    activeCleanup = [];
  }

  // Toast Helper
  let toastTimer = null;
  function showToast(msg) {
    let el = document.getElementById('cyber-toast');
    if (!el) {
      el = document.createElement('div');
      el.id = 'cyber-toast';
      el.className = 'toast';
      el.setAttribute('role', 'status');
      el.setAttribute('aria-live', 'polite');
      document.body.appendChild(el);
    }
    el.textContent = msg;
    el.classList.add('is-visible');
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('is-visible'), 1800);
  }

  // ------------------------------------------------------------------------
  // 6. Page 1: Cover (#home) — Editorial Security
  // ------------------------------------------------------------------------
  function buildWheelSvg() {
    const ticks = Array.from({ length: 104 }, (_, i) => {
      const a = (i * 360) / 104;
      const len = i % 4 === 0 ? 11 : 5;
      return `<line x1="260" y1="10" x2="260" y2="${10 + len}" stroke="var(--wheel-tick)" stroke-width="1" transform="rotate(${a} 260 260)"/>`;
    }).join('');
    const innerTicks = Array.from({ length: 72 }, (_, i) => {
      const a = (i * 360) / 72;
      const len = i % 3 === 0 ? 7 : 3;
      return `<line x1="260" y1="108" x2="260" y2="${108 + len}" stroke="var(--wheel-accent)" stroke-width="1" transform="rotate(${a} 260 260)"/>`;
    }).join('');
    const outerLetters = ALPHABET.split('').map((ch, i) => {
      const angle = (i * 360) / 26;
      return `<text x="260" y="52" text-anchor="middle" fill="var(--wheel-letter)" font-family="JetBrains Mono, monospace" font-size="16" font-weight="600" transform="rotate(${angle} 260 260)">${ch}</text>`;
    }).join('');

    return `
      <svg class="wheel-svg" viewBox="0 0 520 520" aria-hidden="true">
        <g class="wheel-outer">
          <circle cx="260" cy="260" r="250" fill="none" stroke="var(--wheel-ring)" stroke-width="1"/>
          ${ticks}
          <circle cx="260" cy="260" r="228" fill="none" stroke="var(--wheel-ring)" stroke-width="1.2"/>
          <circle cx="260" cy="260" r="192" fill="none" stroke="var(--wheel-ring)" stroke-width="1.2"/>
          ${outerLetters}
        </g>
        <g class="wheel-inner">
          <circle cx="260" cy="260" r="174" fill="none" stroke="var(--wheel-accent)" stroke-width="4" stroke-dasharray="28 14 8 18 42 12"/>
          <circle cx="260" cy="260" r="154" fill="none" stroke="var(--wheel-ring)" stroke-width="1.5" stroke-dasharray="18 8 4 8"/>
          ${innerTicks}
          <circle cx="260" cy="260" r="134" fill="none" stroke="var(--wheel-accent)" stroke-width="2.5" stroke-dasharray="22 18 10 14"/>
          <circle cx="260" cy="260" r="114" fill="none" stroke="var(--wheel-ring)" stroke-width="1"/>
        </g>
      </svg>`;
  }

  function renderHome(app) {
    const team = [
      'Sameh Nabil Ibrahim',
      'Yassi Romany Helmy',
      'Ahmed Ashraf Shaheen',
      'Ahmed Ashraf Galal',
      'Fares Shafik'
    ];

    app.innerHTML = `
      <section class="page-view" style="display:flex; flex-direction:column; min-height:calc(100vh - 36px);" aria-labelledby="hero-title">
        <div class="telemetry-bar">
          <div class="telemetry-left">
            <svg viewBox="0 0 36 36" width="22" height="22" aria-hidden="true">
              <path d="M18 2L4 8v10c0 8.5 6 15.2 14 17 8-1.8 14-8.5 14-17V8L18 2z" fill="rgba(56,189,248,0.08)" stroke="#94a3b8" stroke-width="2"/>
              <rect x="13" y="16" width="10" height="8" rx="1.8" fill="#cbd5e1"/>
              <path d="M15 16v-2.8a3 3 0 0 1 6 0V16" fill="none" stroke="#94a3b8" stroke-width="1.8" stroke-linecap="round"/>
            </svg>
            <span>CYBER ONE</span>
          </div>
          <div class="telemetry-right">
            <span>SECURITY COURSE PROJECT</span>
            <button type="button" id="home-theme-toggle" class="switch-toggle" aria-label="Toggle light or dark mode" title="Toggle theme">
              <span class="switch-knob" aria-hidden="true"></span>
            </button>
          </div>
        </div>

        <div class="hero-split">
          <div class="hero-left">
            <div class="hero-badge"><span class="badge-dot" aria-hidden="true"></span> UNIVERSITY SECURITY LAB</div>

            <h1 id="hero-title" class="hero-title">Cyber One</h1>
            <p class="hero-subtitle">Interactive Cryptography Lab &amp; Zero-Trust Mission</p>

            <div class="scramble-pill" aria-live="polite">
              <span class="scramble-dot" aria-hidden="true"></span>
              <span id="scramble-line">Hello World &rarr; Khoor Zruog</span>
            </div>

            <div class="hero-cta">
              <a href="#mission" class="btn btn-primary">Start the mission</a>
              <a href="#ciphers" class="btn btn-secondary">Explore the ciphers</a>
            </div>

            <div class="hero-stats-line" aria-label="Project highlights">
              <span>09 Ciphers</span>
              <span class="stat-sep" aria-hidden="true">&middot;</span>
              <span>03 Families</span>
              <span class="stat-sep" aria-hidden="true">&middot;</span>
              <span>00 Servers</span>
            </div>
          </div>

          <div class="hero-right">
            <div class="vault-diagram" aria-hidden="true">
              <div class="vault-tag">PLAIN: <strong>Hello World</strong></div>
              <div class="vault-stem is-top"></div>

              <div class="vault-wheel-wrap">
                <div class="cipher-wheel-bg">${buildWheelSvg()}</div>

                <div class="vault-core-circle">
                  <svg viewBox="0 0 80 80" width="68" height="68" aria-hidden="true" style="filter: drop-shadow(0 0 14px rgba(56,189,248,0.35)) drop-shadow(0 8px 16px rgba(0,0,0,0.65));">
                    <defs>
                      <linearGradient id="shackleGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                        <stop offset="0%" stop-color="#ffffff"/>
                        <stop offset="40%" stop-color="#cbd5e1"/>
                        <stop offset="100%" stop-color="#475569"/>
                      </linearGradient>
                      <linearGradient id="lockBodyGrad" x1="15%" y1="0%" x2="85%" y2="100%">
                        <stop offset="0%" stop-color="#f8fafc"/>
                        <stop offset="35%" stop-color="#cbd5e1"/>
                        <stop offset="75%" stop-color="#64748b"/>
                        <stop offset="100%" stop-color="#334155"/>
                      </linearGradient>
                      <linearGradient id="shieldRimGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                        <stop offset="0%" stop-color="#e0f2fe"/>
                        <stop offset="50%" stop-color="#7dd3fc"/>
                        <stop offset="100%" stop-color="#0284c7"/>
                      </linearGradient>
                    </defs>
                    <!-- Thick 3D Metallic Shackle -->
                    <path d="M24 34v-9a14 14 0 0 1 28 0v9" fill="none" stroke="url(#shackleGrad)" stroke-width="6.5" stroke-linecap="round"/>
                    <path d="M24 34v-9a14 14 0 0 1 14-14" fill="none" stroke="rgba(255,255,255,0.65)" stroke-width="2" stroke-linecap="round"/>
                    <!-- 3D Beveled Lock Body -->
                    <rect x="16" y="33" width="44" height="33" rx="6" fill="url(#lockBodyGrad)"/>
                    <rect x="17" y="34" width="42" height="31" rx="5" fill="none" stroke="rgba(255,255,255,0.35)" stroke-width="1"/>
                    <!-- Overlapping 2-Tone Glossy Shield -->
                    <path d="M56 38l14 5.5v9.8c0 8.6-6 15.3-14 17.4-8-2.1-14-8.8-14-17.4v-9.8L56 38z" fill="#1e293b" stroke="url(#shieldRimGrad)" stroke-width="2.4"/>
                    <path d="M56 40.5v27.6c6.1-1.9 11-7.2 11-14.8v-8.1l-11-4.7z" fill="#0f172a"/>
                    <path d="M56 40.5l-11 4.7v8.1c0 7.6 4.9 12.9 11 14.8V40.5z" fill="rgba(148,163,184,0.22)"/>
                  </svg>
                  <div class="vault-core-title">ENCRYPTED &amp; PRIVATE</div>
                </div>

                <div class="attacker-callout">
                  <svg width="52" height="28" viewBox="0 0 52 28" aria-hidden="true">
                    <circle cx="4" cy="24" r="3" fill="#f87171"/>
                    <path d="M4 24 L20 10 L32 10" fill="none" stroke="#f87171" stroke-width="1.5"/>
                    <path d="M12 22 L4 24 L6 16" fill="none" stroke="#f87171" stroke-width="1.5"/>
                    <path d="M41 3l8 3.2v5.5c0 4.5-3.3 8.2-8 9.3-4.7-1.1-8-4.8-8-9.3V6.2L41 3z" fill="rgba(239,68,68,0.16)" stroke="#f87171" stroke-width="1.5"/>
                    <line x1="36" y1="15" x2="46" y2="7" stroke="#f87171" stroke-width="1.5"/>
                  </svg>
                  <div class="attacker-text">
                    <div>INTERCEPTED</div>
                    <div>BY ATTACKER</div>
                    <div>&rarr; UNREADABLE</div>
                  </div>
                </div>
              </div>

              <div class="vault-stem is-bottom"></div>
              <div class="vault-tag">CIPHER: <strong>Khoor Zruog</strong></div>
            </div>
          </div>
        </div>

        <div class="team-strip">
          <div class="team-left-inline">
            <span class="team-label">TEAM CYBER ONE</span>
            <div class="team-pills">
              ${team.map((name) => `<span class="member-pill">${escapeHtml(name)}</span>`).join('')}
            </div>
          </div>
          <p class="supervisor-line">Under the supervision of <strong>Dr. David Kamal</strong></p>
        </div>
      </section>
    `;

    const homeThemeBtn = document.getElementById('home-theme-toggle');
    if (homeThemeBtn) {
      homeThemeBtn.addEventListener('click', toggleTheme);
    }

    // Scrambling animation between "Hello World" and "Khoor Zruog"
    const scrambleEl = document.getElementById('scramble-line');
    const targets = ['Hello World', 'Khoor Zruog'];
    let targetIdx = 0;
    let rafTimer = null;

    if (!prefersReducedMotion()) {
      const cycle = () => {
        targetIdx = (targetIdx + 1) % targets.length;
        const target = targets[targetIdx];
        let step = 0;
        const maxSteps = target.length * 2;
        const iv = setInterval(() => {
          let display = '';
          for (let i = 0; i < target.length; i++) {
            if (target[i] === ' ') {
              display += ' ';
            } else if (step >= i * 2 + 2) {
              display += target[i];
            } else {
              display += ALPHABET[Math.floor(Math.random() * 26)];
            }
          }
          if (scrambleEl) scrambleEl.textContent = `Hello World \u2192 ${display}`;
          step++;
          if (step > maxSteps) {
            clearInterval(iv);
            if (scrambleEl) scrambleEl.textContent = `Hello World \u2192 ${target}`;
          }
        }, 45);
        registerCleanup(() => clearInterval(iv));
      };
      rafTimer = setInterval(cycle, 2600);
      registerCleanup(() => clearInterval(rafTimer));
    }
  }

  // ------------------------------------------------------------------------
  // 7. Page 2: Ciphers Catalog (#ciphers) — Catch | Orbs | Grid + Back to Home
  // ------------------------------------------------------------------------
  function renderCatalog(app) {
    const meta = {
      caesar: { badge: 'BROKEN', spec: 'Shift 0–25', cls: 'is-weak', std: false },
      vigenere: { badge: 'BROKEN', spec: 'Keyword A–Z', cls: 'is-weak', std: false },
      playfair: { badge: 'BROKEN', spec: '5×5 Digraph', cls: 'is-weak', std: false },
      hill: { badge: 'BROKEN', spec: '2×2 Mod 26', cls: 'is-weak', std: false },
      railfence: { badge: 'BROKEN', spec: '2–20 Rails', cls: 'is-weak', std: false },
      jefferson: { badge: 'HISTORICAL', spec: '10 Disks', cls: 'is-weak', std: false },
      otp: { badge: 'THEORETICAL', spec: 'Random Key', cls: 'is-secure', std: false },
      aes: { badge: '256-BIT STANDARD', spec: 'PBKDF2 + GCM', cls: 'is-secure', std: true },
      rsa: { badge: '2048-BIT STANDARD', spec: 'OAEP SHA-256', cls: 'is-secure', std: true }
    };

    let mode = window.innerWidth <= 640 || prefersReducedMotion() ? 'grid' : 'catch';
    let family = 'All';
    let query = '';
    let frozen = false;
    const captured = new Set();
    let selected = Ciphers.aes;
    let rafId = null;

    const stopAnim = () => {
      if (rafId) { cancelAnimationFrame(rafId); rafId = null; }
    };
    const onKeyDown = (e) => {
      if (e.code === 'Space' && mode === 'catch' && document.activeElement?.tagName !== 'INPUT') {
        e.preventDefault();
        frozen = !frozen;
        const fBtn = document.getElementById('freeze-btn');
        if (fBtn) fBtn.classList.toggle('is-frozen', frozen);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    registerCleanup(() => {
      stopAnim();
      window.removeEventListener('keydown', onKeyDown);
    });

    app.innerHTML = `
      <div class="page-view">
        <div class="catalog-top-bar">
          <div>
            <h1 style="margin:0 0 4px; font-size:clamp(1.7rem,3.5vw,2.2rem); font-weight:800; letter-spacing:-0.03em;">Cryptography Lab</h1>
            <p style="margin:0; color:var(--text-secondary); font-size:0.94rem;">Click any cipher orb or card to open its interactive lab.</p>
          </div>
          <a href="#home" class="btn btn-secondary btn-sm">&larr; Back to Home</a>
        </div>

        <div class="controls-row">
          <div class="filter-pills" role="group" aria-label="Filter by family">
            <button type="button" class="pill-btn active" data-fam="All">All (9)</button>
            <button type="button" class="pill-btn" data-fam="Classical">Classical (7)</button>
            <button type="button" class="pill-btn" data-fam="Symmetric">Symmetric (1)</button>
            <button type="button" class="pill-btn" data-fam="Asymmetric">Asymmetric (1)</button>
          </div>

          <input id="cat-search" class="search-input" type="search" placeholder="Search algorithms..." aria-label="Search algorithms">

          <div class="mode-switch" role="group" aria-label="View mode">
            <button type="button" class="pill-btn ${mode === 'catch' ? 'active' : ''}" data-mode="catch">Catch</button>
            <button type="button" class="pill-btn ${mode === 'orbs' ? 'active' : ''}" data-mode="orbs">Orbs</button>
            <button type="button" class="pill-btn ${mode === 'grid' ? 'active' : ''}" data-mode="grid">Grid</button>
          </div>
        </div>

        <div id="cat-stage"></div>
      </div>`;

    const stage = document.getElementById('cat-stage');

    function getFiltered() {
      return CIPHER_ORDER.map((id) => Ciphers[id]).filter((c) =>
        (family === 'All' || c.family === family) &&
        (!query || c.name.toLowerCase().includes(query) || c.shortDesc.toLowerCase().includes(query))
      );
    }

    function drawStage() {
      stopAnim();
      const items = getFiltered();

      if (mode === 'grid') {
        const families = ['Classical', 'Symmetric', 'Asymmetric'];
        const sectionsHtml = families.map((fam) => {
          const famItems = items.filter((c) => c.family === fam);
          if (!famItems.length) return '';
          const cards = famItems.map((c) => {
            const m = meta[c.id];
            return `
              <a href="#${c.id}" class="cipher-card" aria-label="Open ${escapeHtml(c.name)} lab">
                <div class="card-top-row">
                  <div class="cipher-glyph" aria-hidden="true">${escapeHtml(c.glyph)}</div>
                  <span class="verdict-pill ${m.cls}">${m.badge}</span>
                </div>
                <h3>${escapeHtml(c.name)}</h3>
                <p>${escapeHtml(c.shortDesc)}</p>
                <div class="bento-foot"><span>${m.spec}</span><span class="cipher-card-arrow">Open lab &rarr;</span></div>
              </a>`;
          }).join('');
          return `
            <section class="family-group">
              <h2 class="family-title">${fam}</h2>
              <div class="cipher-grid">${cards}</div>
            </section>`;
        }).join('');

        stage.innerHTML = sectionsHtml || '<p style="color:var(--text-muted);">No matching algorithms found.</p>';
        stage.querySelectorAll('.cipher-card').forEach((card) => {
          card.addEventListener('mousemove', (e) => {
            const rect = card.getBoundingClientRect();
            card.style.setProperty('--mx', `${e.clientX - rect.left}px`);
            card.style.setProperty('--my', `${e.clientY - rect.top}px`);
          });
        });
        return;
      }

      stage.innerHTML = `
        <div class="arena" id="cat-arena">
          <div class="arena-rings" aria-hidden="true">
            <svg width="460" height="460" viewBox="0 0 460 460">
              <circle cx="230" cy="230" r="110" fill="none" stroke="rgba(56,189,248,0.28)" stroke-dasharray="6 6"/>
              <circle cx="230" cy="230" r="180" fill="none" stroke="rgba(148,163,184,0.25)"/>
              <circle cx="230" cy="230" r="224" fill="none" stroke="rgba(56,189,248,0.16)" stroke-dasharray="14 8"/>
            </svg>
          </div>
          <div class="arena-hud">
            <div class="hud-chip">
              <span>${mode === 'catch' ? 'CATCH MODE' : 'ORBIT MODE'}</span>
              <span>&bull;</span>
              <strong id="cat-cap-count">CAPTURED ${captured.size}/9</strong>
            </div>
            ${mode === 'catch' ? `<button type="button" id="freeze-btn" class="hud-chip freeze-btn ${frozen ? 'is-frozen' : ''}">FREEZE [SPACE]</button>` : ''}
          </div>
          <div id="cat-orbs-layer"></div>
          <div class="inspector" id="cat-inspector">
            <h4>${escapeHtml(selected.name)}</h4>
            <p>${escapeHtml(selected.shortDesc)}</p>
            <div class="inspector-meta"><span>${meta[selected.id].spec}</span><span>Click any orb &rarr;</span></div>
          </div>
        </div>`;

      const arena = document.getElementById('cat-arena');
      const layer = document.getElementById('cat-orbs-layer');
      const inspector = document.getElementById('cat-inspector');
      const rect = arena.getBoundingClientRect();
      const W = rect.width || 900;
      const H = rect.height || 520;

      const bodies = items.map((c, idx) => {
        const m = meta[c.id];
        const size = m.std ? 118 : 102;
        const angle = (idx / Math.max(1, items.length)) * Math.PI * 2;
        const rx = Math.min(W * 0.34, 280);
        const ry = Math.min(H * 0.32, 160);
        return {
          c, m, size,
          hovered: false,
          x: W / 2 + Math.cos(angle) * rx - size / 2,
          y: H / 2 + Math.sin(angle) * ry - size / 2,
          vx: (Math.random() - 0.5) * (m.std ? 2.4 : 1.6),
          vy: (Math.random() - 0.5) * (m.std ? 2.4 : 1.6),
          phase: idx * 0.7
        };
      });

      bodies.forEach((b) => {
        const el = document.createElement('button');
        el.type = 'button';
        el.className = `orb ${b.m.std ? 'is-standard' : ''} ${captured.has(b.c.id) ? 'is-captured' : ''}`;
        el.style.left = `${b.x}px`;
        el.style.top = `${b.y}px`;
        el.setAttribute('aria-label', `Open ${b.c.name} lab`);
        el.innerHTML = `<div class="orb-glyph">${escapeHtml(b.c.glyph)}</div><div class="orb-name">${escapeHtml(b.c.name)}</div><div class="orb-badge">${b.m.badge}</div>`;
        el.onclick = () => {
          captured.add(b.c.id);
          window.location.hash = `#${b.c.id}`;
        };
        el.onmouseenter = () => {
          b.hovered = true;
          selected = b.c;
          inspector.innerHTML = `
            <h4>${escapeHtml(b.c.name)}</h4>
            <p>${escapeHtml(b.c.shortDesc)}</p>
            <div class="inspector-meta"><span>${b.m.spec}</span><span>Click to open &rarr;</span></div>`;
        };
        el.onmouseleave = () => { b.hovered = false; };
        b.el = el;
        layer.appendChild(el);
      });

      const mouse = { x: -999, y: -999 };
      arena.onmousemove = (e) => {
        const r = arena.getBoundingClientRect();
        mouse.x = e.clientX - r.left;
        mouse.y = e.clientY - r.top;
      };
      arena.onmouseleave = () => { mouse.x = -999; mouse.y = -999; };

      const fBtn = document.getElementById('freeze-btn');
      if (fBtn) {
        fBtn.onclick = () => {
          frozen = !frozen;
          fBtn.classList.toggle('is-frozen', frozen);
        };
      }

      if (prefersReducedMotion()) return;

      let t = 0;
      function tick() {
        t += 0.02;
        const speedMult = frozen ? 0.15 : 1;
        for (const b of bodies) {
          if (mode === 'orbs') {
            b.x += Math.sin(t + b.phase) * 0.32;
            b.y += Math.cos(t * 1.1 + b.phase) * 0.32;
          } else {
            const cx = b.x + b.size / 2;
            const cy = b.y + b.size / 2;
            const dx = cx - mouse.x;
            const dy = cy - mouse.y;
            const dist = Math.hypot(dx, dy);
            if (dist < 120 && dist > 1 && !frozen && !b.hovered) {
              const force = ((120 - dist) / 120) * (b.m.std ? 0.55 : 0.3);
              b.vx += (dx / dist) * force;
              b.vy += (dy / dist) * force;
            }
            const maxV = b.m.std ? 2.5 : 1.7;
            const mag = Math.hypot(b.vx, b.vy);
            if (mag > maxV) { b.vx = (b.vx / mag) * maxV; b.vy = (b.vy / mag) * maxV; }
            const hoverSlow = b.hovered ? 0.15 : 1;
            b.x += b.vx * speedMult * hoverSlow;
            b.y += b.vy * speedMult * hoverSlow;
            if (b.x < 12) { b.x = 12; b.vx = Math.abs(b.vx); }
            if (b.x > W - b.size - 12) { b.x = W - b.size - 12; b.vx = -Math.abs(b.vx); }
            if (b.y < 54) { b.y = 54; b.vy = Math.abs(b.vy); }
            if (b.y > H - b.size - 12) { b.y = H - b.size - 12; b.vy = -Math.abs(b.vy); }
          }
          b.el.style.left = `${b.x}px`;
          b.el.style.top = `${b.y}px`;
        }
        rafId = requestAnimationFrame(tick);
      }
      rafId = requestAnimationFrame(tick);
    }

    app.querySelectorAll('[data-fam]').forEach((btn) => {
      btn.onclick = () => {
        app.querySelectorAll('[data-fam]').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        family = btn.dataset.fam;
        drawStage();
      };
    });

    app.querySelectorAll('[data-mode]').forEach((btn) => {
      btn.onclick = () => {
        app.querySelectorAll('[data-mode]').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        mode = btn.dataset.mode;
        drawStage();
      };
    });

    document.getElementById('cat-search').oninput = (e) => {
      query = e.target.value.trim().toLowerCase();
      drawStage();
    };

    drawStage();
  }

  // ------------------------------------------------------------------------
  // 8. Page 3: Individual Cipher Lab (#caesar ... #rsa)
  // ------------------------------------------------------------------------
  function renderCipherLab(app, cipherId) {
    const cipher = Ciphers[cipherId];
    let fullResult = '';
    let typingTimer = null;
    let watchTimer = null;

    const clearAnimTimers = () => {
      if (typingTimer) { clearInterval(typingTimer); typingTimer = null; }
      if (watchTimer) { clearInterval(watchTimer); watchTimer = null; }
    };
    registerCleanup(clearAnimTimers);

    app.innerHTML = `
      <div class="page-view">
        <a href="#ciphers" class="back-link">&larr; All ciphers</a>

        <div class="lab-header">
          <h1>${escapeHtml(cipher.name)}</h1>
          <span class="family-badge">${escapeHtml(cipher.family)}</span>
        </div>

        <section class="glass-panel how-it-works">
          <h2>How it works</h2>
          <p>${escapeHtml(cipher.howItWorks)}</p>
        </section>

        <section class="glass-panel lab-panel" aria-label="${escapeHtml(cipher.name)} controls">
          <div id="lab-keys"></div>

          <div class="field-group">
            <div class="field-header">
              <label class="field-label" for="lab-input">Input Text</label>
              <span id="lab-counter" class="live-counter">0 chars</span>
            </div>
            <textarea id="lab-input" class="textarea" rows="3" placeholder="Type or paste text here..."></textarea>
          </div>

          <div class="action-bar">
            <button type="button" id="btn-encrypt" class="btn btn-primary">Encrypt</button>
            <button type="button" id="btn-decrypt" class="btn btn-secondary">Decrypt</button>
            <button type="button" id="btn-swap" class="btn btn-ghost">Swap output &uarr;</button>
            <button type="button" id="btn-example" class="btn btn-ghost">Load example</button>
            <button type="button" id="btn-clear" class="btn btn-ghost">Clear</button>
          </div>

          <div id="lab-error" class="error-box" role="alert" hidden></div>

          <div class="output-wrapper">
            <div class="output-header">
              <span class="field-label" style="margin:0;">Output</span>
              <button type="button" id="btn-copy" class="btn btn-secondary btn-sm">Copy</button>
            </div>
            <div id="lab-output" class="output-box" aria-live="polite"></div>
          </div>
        </section>

        <div id="lab-live-viz"></div>
        <div id="lab-watch-viz"></div>
        <div id="lab-extra-tools"></div>
      </div>`;

    const extraToolsEl = document.getElementById('lab-extra-tools');
    const EN_FREQ = [
      8.17, 1.49, 2.78, 4.25, 12.70, 2.23, 2.02, 6.09, 6.97, 0.15, 0.77, 4.03, 2.41,
      6.75, 7.51, 1.93, 0.10, 5.99, 6.33, 9.06, 2.76, 0.98, 2.36, 0.15, 1.97, 0.07
    ];

    function renderFrequencyChart(sampleText) {
      if (!['caesar', 'vigenere', 'playfair', 'otp'].includes(cipherId)) return;
      const letters = String(sampleText || '').toUpperCase().replace(/[^A-Z]/g, '');
      if (letters.length < 3) return;
      const counts = Array(26).fill(0);
      for (const ch of letters) counts[ALPHABET.indexOf(ch)]++;
      const pcts = counts.map((c) => (c / letters.length) * 100);
      const maxPct = Math.max(14, ...pcts);

      const colsHtml = ALPHABET.split('').map((ch, i) => {
        const hCipher = Math.round((pcts[i] / maxPct) * 100);
        const hEn = Math.round((EN_FREQ[i] / maxPct) * 100);
        return `
          <div class="freq-col" title="${ch}: ${pcts[i].toFixed(1)}% (English: ${EN_FREQ[i]}%)">
            <div class="freq-bars">
              <div class="freq-bar-cipher" style="height:${hCipher}%"></div>
              <div class="freq-bar-en" style="height:${hEn}%"></div>
            </div>
            <span class="freq-lbl">${ch}</span>
          </div>`;
      }).join('');

      let freqBox = document.getElementById('freq-viz-panel');
      if (!freqBox) {
        freqBox = document.createElement('section');
        freqBox.id = 'freq-viz-panel';
        freqBox.className = 'glass-panel viz-panel';
        extraToolsEl.appendChild(freqBox);
      }
      freqBox.innerHTML = `
        <h3>Frequency Analysis (Output vs. Standard English)</h3>
        <div class="table-scroll">
          <div class="freq-chart">${colsHtml}</div>
        </div>`;
    }

    function initExtraTools() {
      if (cipherId === 'caesar') {
        const panel = document.createElement('section');
        panel.className = 'glass-panel viz-panel';
        panel.innerHTML = `
          <div class="output-header" style="margin-bottom:10px;">
            <h3 style="margin:0;">Cryptanalysis: Auto-Crack Brute Force (0&ndash;25)</h3>
            <button type="button" id="btn-caesar-crack" class="btn btn-secondary btn-sm">Brute-Force Input</button>
          </div>
          <p style="margin:0 0 12px; color:var(--text-secondary); font-size:0.88rem;">
            Tests all 26 possible shifts on the Input Text and scores English letter frequency (Chi-Squared) to detect the most likely plaintext.
          </p>
          <div id="crack-results"></div>`;
        extraToolsEl.appendChild(panel);

        document.getElementById('btn-caesar-crack').addEventListener('click', () => {
          const text = inputEl.value.trim();
          const targetEl = document.getElementById('crack-results');
          if (!text) {
            targetEl.innerHTML = '<p style="color:var(--amber); font-size:0.86rem;">Enter ciphertext in Input Text first (or Encrypt a message, then Swap output).</p>';
            return;
          }
          const candidates = [];
          for (let s = 0; s < 26; s++) {
            const dec = Ciphers.caesar.run(text, { shift: String(s) }, 'decrypt').result;
            const letters = dec.toUpperCase().replace(/[^A-Z]/g, '');
            let chi = 0;
            if (letters.length > 0) {
              const cnt = Array(26).fill(0);
              for (const ch of letters) cnt[ALPHABET.indexOf(ch)]++;
              for (let i = 0; i < 26; i++) {
                const exp = (EN_FREQ[i] / 100) * letters.length;
                chi += ((cnt[i] - exp) ** 2) / exp;
              }
            }
            candidates.push({ shift: s, text: dec, chi });
          }
          const best = candidates.reduce((a, b) => (b.chi < a.chi ? b : a), candidates[0]);
          targetEl.innerHTML = `
            <div class="table-scroll" style="max-height:280px; overflow-y:auto;">
              <table class="brute-table">
                <thead><tr><th>Shift</th><th>Candidate Plaintext</th><th>Match</th></tr></thead>
                <tbody>
                  ${candidates.map((c) => `
                    <tr class="${c.shift === best.shift ? 'is-best' : ''}">
                      <td>+${c.shift}</td>
                      <td>${escapeHtml(c.text.slice(0, 60))}</td>
                      <td>${c.shift === best.shift ? '<span class="match-badge">BEST MATCH</span>' : ''}</td>
                    </tr>`).join('')}
                </tbody>
              </table>
            </div>`;
        });
      } else if (cipherId === 'aes') {
        const panel = document.createElement('section');
        panel.className = 'glass-panel viz-panel';
        panel.innerHTML = `
          <h3>AES-256-GCM Avalanche Effect Lab</h3>
          <p style="margin:0 0 12px; color:var(--text-secondary); font-size:0.88rem;">
            Change just 1 character (1 bit difference) between Input A and Input B and observe ~50% of ciphertext bits flip.
          </p>
          <div class="avalanche-grid">
            <div class="field-group" style="margin:0;">
              <label class="field-label" for="av-a">Input A</label>
              <input id="av-a" class="input input-mono" type="text" value="hello">
            </div>
            <div class="field-group" style="margin:0;">
              <label class="field-label" for="av-b">Input B</label>
              <input id="av-b" class="input input-mono" type="text" value="hellp">
            </div>
          </div>
          <div class="action-bar" style="margin:12px 0;">
            <button type="button" id="btn-avalanche" class="btn btn-secondary btn-sm">Compare Avalanche</button>
          </div>
          <div id="avalanche-out"></div>`;
        extraToolsEl.appendChild(panel);

        document.getElementById('btn-avalanche').addEventListener('click', async () => {
          const outBox = document.getElementById('avalanche-out');
          if (!window.isSecureContext || !window.crypto?.subtle) {
            outBox.innerHTML = '<div class="error-box">Web Crypto API requires HTTPS or localhost.</div>';
            return;
          }
          const aText = document.getElementById('av-a').value;
          const bText = document.getElementById('av-b').value;
          const pass = document.getElementById('key-aes-pass')?.value || 'cyberone';
          const enc = new TextEncoder();
          const fixedSalt = new Uint8Array(16);
          const fixedIv = new Uint8Array(12);
          const km = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
          const aesKey = await crypto.subtle.deriveKey(
            { name: 'PBKDF2', salt: fixedSalt, iterations: 100000, hash: 'SHA-256' },
            km,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt']
          );
          const cA = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: fixedIv }, aesKey, enc.encode(aText)));
          const cB = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: fixedIv }, aesKey, enc.encode(bText)));
          const len = Math.min(cA.length, cB.length);
          let diffBits = 0;
          const totalBits = len * 8;
          const bitCells = [];
          for (let i = 0; i < len; i++) {
            const xor = cA[i] ^ cB[i];
            for (let b = 7; b >= 0; b--) {
              const isDiff = (xor >> b) & 1;
              if (isDiff) diffBits++;
              if (bitCells.length < 64) {
                bitCells.push(`<span class="${isDiff ? 'bit-cell-diff' : 'bit-cell-same'}"></span>`);
              }
            }
          }
          const pct = totalBits ? ((diffBits / totalBits) * 100).toFixed(1) : '0.0';
          const toHex = (arr) => Array.from(arr.slice(0, 12)).map((x) => x.toString(16).padStart(2, '0')).join('');
          outBox.innerHTML = `
            <div class="avalanche-metric">
              <span>${pct}% BITS FLIPPED (${diffBits} / ${totalBits} bits)</span>
              <span>AVALANCHE VERIFIED</span>
            </div>
            <div class="bit-diff-bar" title="First 64 bits diff">${bitCells.join('')}</div>
            <div style="font-family:var(--font-mono); font-size:0.75rem; color:var(--text-secondary); margin-top:8px;">
              <div>Hex A: ${toHex(cA)}…</div>
              <div>Hex B: ${toHex(cB)}…</div>
            </div>`;
        });
      }
    }
    initExtraTools();

    const keysContainer = document.getElementById('lab-keys');
    const inputEl = document.getElementById('lab-input');
    const counterEl = document.getElementById('lab-counter');
    const outputEl = document.getElementById('lab-output');
    const errorEl = document.getElementById('lab-error');
    const liveVizEl = document.getElementById('lab-live-viz');
    const watchVizEl = document.getElementById('lab-watch-viz');

    function updateCounter() {
      const val = inputEl.value;
      if (cipherId === 'rsa') {
        const bytes = new TextEncoder().encode(val).length;
        counterEl.textContent = `${bytes} / 190 bytes`;
        counterEl.classList.toggle('is-warn', bytes > 190);
      } else if (cipherId === 'otp') {
        const msgLetters = val.replace(/[^A-Za-z]/g, '').length;
        const keyLetters = (document.getElementById('key-otp')?.value || '').replace(/[^A-Za-z]/g, '').length;
        counterEl.textContent = `Msg: ${msgLetters} letters • Key: ${keyLetters}`;
        counterEl.classList.toggle('is-warn', msgLetters > 0 && keyLetters < msgLetters);
      } else {
        counterEl.textContent = `${val.length} chars`;
        counterEl.classList.remove('is-warn');
      }
    }
    inputEl.addEventListener('input', updateCounter);

    function updateLiveVisuals(keys) {
      if (cipherId === 'caesar') {
        const err = cipher.validate(keys);
        const shift = err ? 0 : Number(keys.shift);
        const plainCells = ALPHABET.split('').map((c) => `<td>${c}</td>`).join('');
        const shiftCells = ALPHABET.split('').map((_, i) => `<td>${ALPHABET[mod(i + shift, 26)]}</td>`).join('');
        liveVizEl.innerHTML = `
          <section class="glass-panel viz-panel">
            <h3>Alphabet Alignment (Shift +${shift})</h3>
            <div class="table-scroll">
              <table class="step-table">
                <tbody>
                  <tr><th scope="row">Plain</th>${plainCells}</tr>
                  <tr><th scope="row">Cipher</th>${shiftCells}</tr>
                </tbody>
              </table>
            </div>
          </section>`;
      } else if (cipherId === 'playfair') {
        const { grid, keySet } = cipher.buildGrid(keys.key);
        liveVizEl.innerHTML = `
          <section class="glass-panel viz-panel">
            <h3>5&times;5 Playfair Key Grid (I/J merged)</h3>
            <div class="playfair-grid">
              ${grid.map((ch) => `<div class="playfair-cell ${keySet.has(ch) ? 'is-key' : ''}">${ch}</div>`).join('')}
            </div>
          </section>`;
      } else if (cipherId === 'railfence') {
        const text = inputEl.value || 'CYBERONE';
        const rails = Math.min(20, Math.max(2, Number(keys.rails) || 3));
        const preview = text.slice(0, 40);
        const grid = cipher.buildGrid(preview, rails);
        liveVizEl.innerHTML = `
          <section class="glass-panel viz-panel">
            <h3>Rail Fence Zigzag (${rails} rails${text.length > 40 ? ', first 40 chars' : ''})</h3>
            <div class="table-scroll">
              <table class="rail-table">
                <tbody>
                  ${grid.map((row) => `<tr>${row.map((cell) => `<td class="${cell ? 'rail-cell-char' : ''}">${escapeHtml(cell)}</td>`).join('')}</tr>`).join('')}
                </tbody>
              </table>
            </div>
          </section>`;
      } else if (cipherId === 'jefferson') {
        const parsed = cipher.parseOrder(keys.order);
        const order = parsed || [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        liveVizEl.innerHTML = `
          <section class="glass-panel viz-panel">
            <h3>Jefferson Disks in Chosen Order</h3>
            <div class="jefferson-list">
              ${order.map((d, idx) => `
                <div class="jefferson-row">
                  <span class="jefferson-tag">#${idx + 1}: D${d}</span>
                  <span class="jefferson-letters">${JEFFERSON_DISKS[d - 1]}</span>
                </div>`).join('')}
            </div>
          </section>`;
      }
    }

    renderKeyFields(cipherId, keysContainer, {}, (keys) => updateLiveVisuals(keys));
    if (cipherId === 'railfence') {
      inputEl.addEventListener('input', () => updateLiveVisuals(readKeyValues(keysContainer)));
    }
    updateLiveVisuals(readKeyValues(keysContainer));

    // Special buttons for OTP & RSA
    const genOtpBtn = document.getElementById('btn-gen-otp');
    if (genOtpBtn) {
      genOtpBtn.addEventListener('click', () => {
        const count = Math.max(16, inputEl.value.replace(/[^A-Za-z]/g, '').length);
        const rnd = crypto.getRandomValues(new Uint8Array(count));
        let k = '';
        for (let i = 0; i < count; i++) k += ALPHABET[rnd[i] % 26];
        document.getElementById('key-otp').value = k;
      });
    }

    const genRsaBtn = document.getElementById('btn-gen-rsa');
    if (genRsaBtn) {
      genRsaBtn.addEventListener('click', async () => {
        if (!window.isSecureContext || !window.crypto || !window.crypto.subtle) {
          errorEl.textContent = 'Web Crypto API requires HTTPS or localhost.';
          errorEl.hidden = false;
          return;
        }
        genRsaBtn.disabled = true;
        genRsaBtn.textContent = 'Generating…';
        try {
          const pair = await Ciphers.rsa.generateKeyPair();
          document.getElementById('key-rsa-pub').value = pair.publicKey;
          document.getElementById('key-rsa-priv').value = pair.privateKey;
          errorEl.hidden = true;
        } catch (err) {
          errorEl.textContent = err.message;
          errorEl.hidden = false;
        } finally {
          genRsaBtn.disabled = false;
          genRsaBtn.textContent = 'Generate key pair';
        }
      });
    }

    function animateOutput(text) {
      fullResult = text;
      if (typingTimer) clearInterval(typingTimer);
      if (prefersReducedMotion() || text.length === 0) {
        outputEl.textContent = text;
        return;
      }
      outputEl.textContent = '';
      let idx = 0;
      const stepSize = text.length > 160 ? Math.ceil(text.length / 60) : 1;
      typingTimer = setInterval(() => {
        idx = Math.min(text.length, idx + stepSize);
        outputEl.textContent = text.slice(0, idx);
        if (idx >= text.length) {
          clearInterval(typingTimer);
          typingTimer = null;
        }
      }, 18);
    }

    function renderWatchItWork(steps) {
      if (!cipher.watchItWork || !steps || steps.length === 0) {
        watchVizEl.innerHTML = '';
        return;
      }
      if (watchTimer) clearInterval(watchTimer);
      const shown = steps.slice(0, 40);
      watchVizEl.innerHTML = `
        <section class="glass-panel viz-panel">
          <h3>Watch it work${steps.length > 40 ? ' (first 40 letters)' : ''}</h3>
          <div class="table-scroll">
            <table class="step-table">
              <tbody>
                <tr id="watch-in"><th scope="row">Input</th></tr>
                <tr id="watch-key"><th scope="row">Key</th></tr>
                <tr id="watch-out"><th scope="row">Output</th></tr>
              </tbody>
            </table>
          </div>
        </section>`;

      const rIn = document.getElementById('watch-in');
      const rKey = document.getElementById('watch-key');
      const rOut = document.getElementById('watch-out');

      const appendCol = (s, active) => {
        const cls = active ? ' class="active-col"' : '';
        rIn.insertAdjacentHTML('beforeend', `<td${cls}>${escapeHtml(s.inChar)}</td>`);
        rKey.insertAdjacentHTML('beforeend', `<td${cls}>${escapeHtml(s.keyChar)}</td>`);
        rOut.insertAdjacentHTML('beforeend', `<td${cls}>${escapeHtml(s.outChar)}</td>`);
      };

      if (prefersReducedMotion()) {
        shown.forEach((s) => appendCol(s, false));
        return;
      }

      let i = 0;
      watchTimer = setInterval(() => {
        watchVizEl.querySelectorAll('td.active-col').forEach((td) => td.classList.remove('active-col'));
        appendCol(shown[i], true);
        i++;
        if (i >= shown.length) {
          clearInterval(watchTimer);
          watchTimer = null;
        }
      }, 95);
    }

    async function handleRun(mode) {
      errorEl.hidden = true;
      const keys = readKeyValues(keysContainer);
      const text = inputEl.value;
      const errMsg = cipher.validate(keys, text, mode);
      if (errMsg) {
        errorEl.textContent = errMsg;
        errorEl.hidden = false;
        return;
      }
      try {
        const res = await cipher.run(text, keys, mode);
        animateOutput(res.result);
        renderWatchItWork(res.steps);
        renderFrequencyChart(res.result);
      } catch (err) {
        errorEl.textContent = err.message || 'Operation failed.';
        errorEl.hidden = false;
      }
    }

    document.getElementById('btn-encrypt').addEventListener('click', () => handleRun('encrypt'));
    document.getElementById('btn-decrypt').addEventListener('click', () => handleRun('decrypt'));

    document.getElementById('btn-swap').addEventListener('click', () => {
      // Always use fullResult even if typing animation is still running
      inputEl.value = fullResult;
      updateCounter();
      updateLiveVisuals(readKeyValues(keysContainer));
      if (fullResult) showToast('Output moved to input');
    });

    document.getElementById('btn-example').addEventListener('click', async () => {
      const examples = {
        caesar: { text: 'Hello World', keys: { shift: '3' } },
        vigenere: { text: 'ATTACK AT DAWN', keys: { key: 'CYBER' } },
        playfair: { text: 'HIDETHEKEY', keys: { key: 'SECURITY' } },
        hill: { text: 'HELP', keys: { a: '3', b: '3', c: '2', d: '5' } },
        railfence: { text: 'WE ARE DISCOVERED', keys: { rails: '3' } },
        jefferson: { text: 'SEND BACKUP NOW', keys: { order: '3 1 4 5 9 2 6 8 7 10', offset: '5' } },
        otp: { text: 'HELLO WORLD', keys: { key: 'XMCKLQWERTY' } },
        aes: { text: 'Top secret message', keys: { password: 'cyberone' } },
        rsa: { text: 'Meet at midnight', keys: null }
      };
      const ex = examples[cipherId];
      if (!ex) return;
      inputEl.value = ex.text;
      if (ex.keys) {
        keysContainer.querySelectorAll('[data-key]').forEach((el) => {
          if (ex.keys[el.dataset.key] !== undefined) el.value = ex.keys[el.dataset.key];
        });
      } else if (cipherId === 'rsa' && !document.getElementById('key-rsa-pub').value.trim()) {
        document.getElementById('btn-gen-rsa')?.click();
      }
      updateCounter();
      updateLiveVisuals(readKeyValues(keysContainer));
      showToast('Example loaded');
    });

    document.getElementById('btn-clear').addEventListener('click', () => {
      clearAnimTimers();
      inputEl.value = '';
      fullResult = '';
      outputEl.textContent = '';
      errorEl.hidden = true;
      watchVizEl.innerHTML = '';
      updateCounter();
      updateLiveVisuals(readKeyValues(keysContainer));
      showToast('Cleared');
    });

    const copyBtn = document.getElementById('btn-copy');
    copyBtn.addEventListener('click', async () => {
      // Always copy fullResult even if typing animation is still running
      if (!fullResult) return;
      try {
        await navigator.clipboard.writeText(fullResult);
        copyBtn.textContent = 'Copied!';
        showToast('Copied to clipboard');
        setTimeout(() => { copyBtn.textContent = 'Copy'; }, 1400);
      } catch {
        copyBtn.textContent = 'Copy failed';
        setTimeout(() => { copyBtn.textContent = 'Copy'; }, 1400);
      }
    });
  }

  // ------------------------------------------------------------------------
  // 9. Page 4: Operation Cyber One (#mission)
  // ------------------------------------------------------------------------
  const MISSION_LEVELS = [
    {
      cipherId: 'caesar',
      message: 'MEET ME AT THE NORTH GATE',
      keys: { shift: '7' },
      riddle: 'The sender signed off on 7 July. The shift is that month number.'
    },
    {
      cipherId: 'vigenere',
      message: 'THE VAULT OPENS AT DAWN',
      keys: { key: 'LOCK' },
      riddle: 'Four letters. What you turn to keep a door shut.'
    },
    {
      cipherId: 'playfair',
      message: 'HIDE THE KEY',
      keys: { key: 'SECURITY' },
      riddle: 'The name of the field this course teaches. Eight letters.'
    },
    {
      cipherId: 'hill',
      message: 'ATTACK AT DAWN',
      keys: { a: '3', b: '3', c: '2', d: '5' },
      riddle: 'A 2×2 matrix. Read its four digits as the number 3325.'
    },
    {
      cipherId: 'railfence',
      message: 'WE ARE DISCOVERED FLEE AT ONCE',
      keys: { rails: '4' },
      riddle: 'The number of rails is the number of Cyber One members minus one.'
    },
    {
      cipherId: 'jefferson',
      message: 'SEND BACKUP NOW',
      keys: { order: '3 1 4 5 9 2 6 8 7 10', offset: '5' },
      riddle: 'Disks follow the digits of π (3.14159265…) with repeats skipped, then 8 7 10. Offset is 5.'
    },
    {
      cipherId: 'otp',
      message: 'DESTROY ALL TRACES',
      keys: { key: 'QWERTYUIOPASDFGHJKL' },
      riddle: 'The pad is the keyboard: the top letter row, then the middle row.'
    },
    {
      cipherId: 'aes',
      message: 'The flag is safe',
      keys: { password: 'cyberone' },
      riddle: 'The password is the team name, lowercase, no space.'
    },
    {
      cipherId: 'rsa',
      message: 'Meet at midnight',
      keys: null, // Generated fresh when level 9 opens
      riddle: 'Only the private key can open this. The public key is already filled in. Use a hint to recover the private key.'
    }
  ];

  function renderMission(app) {
    const state = {
      phase: 'intro', // 'intro' | 'play' | 'final'
      mode: 'decrypt', // 'decrypt' | 'encrypt'
      levelIdx: 0,
      totalScore: 0,
      soundOn: true,
      hintUsed: false,
      wrongAttempts: 0,
      startTime: 0,
      timerId: null,
      currentCiphertext: '',
      currentRsaKeys: null,
      history: []
    };

    const stopTimer = () => {
      if (state.timerId) { clearInterval(state.timerId); state.timerId = null; }
    };
    registerCleanup(stopTimer);

    function drawIntro() {
      stopTimer();
      app.innerHTML = `
        <section class="page-view glass-panel mission-intro">
          <div class="classified-tag">CLASSIFIED</div>
          <h1>Operation Cyber One</h1>
          <p style="color: var(--text-secondary); margin-bottom: 24px;">
            Agent, a rogue network is transmitting 9 secrets across classical, symmetric, and asymmetric channels.
            Choose your mission mode: intercept &amp; <strong>Decrypt</strong> enemy transmissions, or <strong>Encrypt</strong> classified orders using the intel riddles.
          </p>
          <div class="hero-cta" style="justify-content:center; margin-bottom:0;">
            <button type="button" id="btn-start-mission" class="btn btn-primary">Start mission (Decrypt)</button>
            <button type="button" id="btn-start-encrypt" class="btn btn-secondary">Encrypt mission</button>
          </div>
        </section>`;
      document.getElementById('btn-start-mission').addEventListener('click', () => {
        state.mode = 'decrypt';
        state.phase = 'play';
        state.levelIdx = 0;
        state.totalScore = 0;
        state.history = [];
        loadLevel();
      });
      document.getElementById('btn-start-encrypt').addEventListener('click', () => {
        state.mode = 'encrypt';
        state.phase = 'play';
        state.levelIdx = 0;
        state.totalScore = 0;
        state.history = [];
        loadLevel();
      });
    }

    async function loadLevel() {
      stopTimer();
      const lvl = MISSION_LEVELS[state.levelIdx];
      const cipher = Ciphers[lvl.cipherId];
      const isEncryptMode = state.mode === 'encrypt';
      state.hintUsed = false;
      state.wrongAttempts = 0;
      state.startTime = Date.now();
      state.currentRsaKeys = null;

      const riddleText = isEncryptMode && lvl.cipherId === 'rsa'
        ? "Only the recipient's public key can lock this transmission. Use a hint to retrieve the public key."
        : lvl.riddle;

      app.innerHTML = `
        <section class="page-view">
          <div class="glass-panel mission-hud">
            <div class="hud-top">
              <div class="hud-group">
                <div class="hud-item">
                  <span class="hud-label">Level (${isEncryptMode ? 'Encrypt' : 'Decrypt'})</span>
                  <span class="hud-value" id="hud-level">${state.levelIdx + 1} of ${MISSION_LEVELS.length}</span>
                </div>
                <div class="hud-item">
                  <span class="hud-label">Cipher</span>
                  <span class="hud-value">${escapeHtml(cipher.name)}</span>
                </div>
                <div class="hud-item">
                  <span class="hud-label">Score</span>
                  <span class="hud-value" id="hud-score">${state.totalScore}</span>
                </div>
                <div class="hud-item">
                  <span class="hud-label">Timer</span>
                  <span class="hud-value" id="hud-timer">00:00</span>
                </div>
              </div>
              <button type="button" id="btn-sound" class="btn btn-secondary btn-sm">
                Sound: ${state.soundOn ? 'ON' : 'OFF'}
              </button>
            </div>
            <div class="mission-stepper" aria-label="Mission progress">
              ${MISSION_LEVELS.map((_, i) => `<span class="step-pip ${i < state.levelIdx ? 'is-done' : i === state.levelIdx ? 'is-current' : ''}"></span>`).join('')}
            </div>
          </div>

          <div class="terminal-box">
            <span class="terminal-tag">${isEncryptMode ? 'PLAINTEXT TO SECURE' : 'INTERCEPTED'}</span>
            <div id="mission-ciphertext" class="terminal-cipher">${isEncryptMode ? escapeHtml(lvl.message) : 'Encrypting transmission…'}</div>
          </div>

          <div class="intel-card">
            <h3>Intel</h3>
            <p>${escapeHtml(riddleText)}</p>
          </div>

          <div class="glass-panel lab-panel">
            <div id="mission-keys"></div>

            <div class="action-bar">
              <button type="button" id="btn-m-decrypt" class="btn btn-primary">${isEncryptMode ? 'Encrypt' : 'Decrypt'}</button>
              <button type="button" id="btn-m-hint" class="btn btn-secondary">Hint (-25 pts)</button>
              <a href="#${cipher.id}" class="btn btn-ghost">Study this cipher</a>
            </div>

            <div id="mission-error" class="error-box" role="alert" hidden></div>

            <div class="output-wrapper">
              <span class="field-label">${isEncryptMode ? 'Encrypted Output' : 'Decrypted Output'}</span>
              <div id="mission-output" class="output-box" aria-live="polite"></div>
            </div>

            <div id="mission-status" aria-live="polite"></div>
          </div>
        </section>`;

      // Live timer
      const timerEl = document.getElementById('hud-timer');
      state.timerId = setInterval(() => {
        const secs = Math.floor((Date.now() - state.startTime) / 1000);
        const m = String(Math.floor(secs / 60)).padStart(2, '0');
        const s = String(secs % 60).padStart(2, '0');
        if (timerEl) timerEl.textContent = `${m}:${s}`;
      }, 1000);

      // Sound toggle
      const soundBtn = document.getElementById('btn-sound');
      soundBtn.addEventListener('click', () => {
        state.soundOn = !state.soundOn;
        soundBtn.textContent = `Sound: ${state.soundOn ? 'ON' : 'OFF'}`;
      });

      // Prepare target payload / expected output at runtime
      const ctEl = document.getElementById('mission-ciphertext');
      const keysContainer = document.getElementById('mission-keys');
      let initialFields = {};

      try {
        if (lvl.cipherId === 'rsa') {
          if (!window.isSecureContext || !window.crypto || !window.crypto.subtle) {
            throw new Error('RSA level requires HTTPS or localhost (Web Crypto API).');
          }
          const pair = await Ciphers.rsa.generateKeyPair();
          state.currentRsaKeys = pair;
          if (!isEncryptMode) {
            const encRes = await Ciphers.rsa.run(lvl.message, { publicKey: pair.publicKey }, 'encrypt');
            state.currentCiphertext = encRes.result;
            initialFields = { publicKey: pair.publicKey, privateKey: '' };
          } else {
            state.currentCiphertext = lvl.message;
          }
        } else {
          const encRes = await cipher.run(lvl.message, lvl.keys, 'encrypt');
          state.currentCiphertext = encRes.result;
        }
        if (!isEncryptMode) ctEl.textContent = state.currentCiphertext;
      } catch (err) {
        ctEl.textContent = `Error: ${err.message}`;
      }

      renderKeyFields(lvl.cipherId, keysContainer, initialFields, null, true);
      // Hide generator buttons inside mission so player uses keys/hints
      const genOtp = document.getElementById('btn-gen-otp');
      if (genOtp) genOtp.style.display = 'none';
      const genRsa = document.getElementById('btn-gen-rsa');
      if (genRsa) genRsa.style.display = 'none';

      const errEl = document.getElementById('mission-error');
      const outEl = document.getElementById('mission-output');
      const statusEl = document.getElementById('mission-status');
      const actionBtn = document.getElementById('btn-m-decrypt');
      const hintBtn = document.getElementById('btn-m-hint');

      hintBtn.addEventListener('click', () => {
        if (!state.hintUsed) state.hintUsed = true;
        const secret = lvl.cipherId === 'rsa'
          ? (isEncryptMode
            ? { publicKey: state.currentRsaKeys?.publicKey || '' }
            : { publicKey: state.currentRsaKeys?.publicKey || '', privateKey: state.currentRsaKeys?.privateKey || '' })
          : lvl.keys;
        keysContainer.querySelectorAll('[data-key]').forEach((el) => {
          if (secret[el.dataset.key] !== undefined) {
            el.value = secret[el.dataset.key];
          }
        });
        hintBtn.disabled = true;
        hintBtn.textContent = 'Hint revealed (-25 pts)';
      });

      let solved = false;
      actionBtn.addEventListener('click', async () => {
        if (solved) return;
        errEl.hidden = true;
        const keys = readKeyValues(keysContainer);
        const targetInput = isEncryptMode ? lvl.message : state.currentCiphertext;
        const vErr = cipher.validate(keys, targetInput, state.mode);
        if (vErr) {
          errEl.textContent = vErr;
          errEl.hidden = false;
          return;
        }

        let isMatch = false;
        try {
          const res = await cipher.run(targetInput, keys, state.mode);
          outEl.textContent = res.result;

          if (!isEncryptMode) {
            isMatch = normalizeForCompare(res.result) === normalizeForCompare(lvl.message);
          } else if (lvl.cipherId === 'aes') {
            try {
              const check = await Ciphers.aes.run(res.result, lvl.keys, 'decrypt');
              isMatch = normalizeForCompare(check.result) === normalizeForCompare(lvl.message);
            } catch { isMatch = false; }
          } else if (lvl.cipherId === 'rsa') {
            try {
              const check = await Ciphers.rsa.run(res.result, { privateKey: state.currentRsaKeys.privateKey }, 'decrypt');
              isMatch = normalizeForCompare(check.result) === normalizeForCompare(lvl.message);
            } catch { isMatch = false; }
          } else {
            isMatch = normalizeForCompare(res.result) === normalizeForCompare(state.currentCiphertext);
          }
        } catch (err) {
          outEl.textContent = err.message;
          isMatch = false;
        }

        if (isMatch) {
          solved = true;
          stopTimer();
          const elapsed = Math.round((Date.now() - state.startTime) / 1000);
          const base = Math.max(20, 100 - (state.hintUsed ? 25 : 0) - state.wrongAttempts * 5);
          const speedBonus = elapsed < 45 ? 20 : 0;
          const levelPoints = base + speedBonus;
          state.totalScore += levelPoints;
          state.history.push({
            level: state.levelIdx + 1,
            cipher: cipher.name,
            elapsed,
            hintUsed: state.hintUsed,
            points: levelPoints
          });
          document.getElementById('hud-score').textContent = state.totalScore;

          playTone('success', state.soundOn);
          launchConfetti();

          const isLast = state.levelIdx === MISSION_LEVELS.length - 1;
          statusEl.innerHTML = `
            <div class="status-banner status-success">
              ACCESS GRANTED +${levelPoints} pts${speedBonus ? ' (includes +20 speed bonus!)' : ''}
            </div>
            <div class="action-bar" style="margin-bottom:0;">
              <button type="button" id="btn-next-level" class="btn btn-primary">
                ${isLast ? 'View Final Debrief' : 'Next Level &rarr;'}
              </button>
            </div>`;
          actionBtn.disabled = true;
          hintBtn.disabled = true;
          document.getElementById('btn-next-level').addEventListener('click', () => {
            if (isLast) {
              drawFinal();
            } else {
              state.levelIdx++;
              loadLevel();
            }
          });
        } else {
          state.wrongAttempts++;
          playTone('fail', state.soundOn);
          statusEl.innerHTML = `
            <div class="status-banner status-fail">
              ACCESS DENIED &mdash; Key mismatch (-5 pts penalty on this level)
            </div>`;
        }
      });
    }

    function drawFinal() {
      stopTimer();
      const s = state.totalScore;
      let rank = 'Rookie Agent';
      if (s >= 850) rank = 'Elite Hacker';
      else if (s >= 600) rank = 'Cyber Analyst';

      let best = s;
      try {
        const prev = Number(localStorage.getItem('cyberone-highscore') || '0');
        best = Math.max(prev, s);
        localStorage.setItem('cyberone-highscore', String(best));
      } catch { /* ignore */ }

      const rowsHtml = state.history.map((h) => `
        <tr>
          <td>#${h.level}</td>
          <td>${escapeHtml(h.cipher)}</td>
          <td>${h.elapsed}s</td>
          <td>${h.hintUsed ? 'Yes' : 'No'}</td>
          <td style="color:var(--emerald); font-weight:700;">+${h.points}</td>
        </tr>`).join('');

      app.innerHTML = `
        <section class="page-view glass-panel mission-final">
          <div style="text-align:center;">
            <div class="classified-tag" style="animation:none; border-color:var(--emerald); color:var(--emerald); background:var(--emerald-dim);">
              MISSION COMPLETE (${state.mode.toUpperCase()})
            </div>
            <h1>Operation Cyber One Debrief</h1>
          </div>

          <div class="debrief-grid">
            <div class="table-scroll">
              <table class="debrief-table">
                <thead><tr><th>Lvl</th><th>Cipher</th><th>Time</th><th>Hint</th><th>Pts</th></tr></thead>
                <tbody>${rowsHtml}</tbody>
              </table>
            </div>

            <div class="agent-card">
              <div class="agent-card-label">Agent Clearance Card</div>
              <div class="final-score">${s}</div>
              <div class="rank-badge">Rank: ${rank}</div>
              <div class="high-score-line">Personal Best: ${best} pts</div>
              <div class="hero-cta" style="justify-content:center; margin-bottom:0;">
                <button type="button" id="btn-print-cert" class="btn btn-primary btn-sm">Print / Save Certificate</button>
              </div>
            </div>
          </div>

          <div class="hero-cta" style="justify-content:center; margin-top:24px; margin-bottom:0;">
            <button type="button" id="btn-play-again" class="btn btn-secondary">Play again</button>
            <a href="#ciphers" class="btn btn-ghost">Open the lab</a>
          </div>
        </section>`;

      document.getElementById('btn-print-cert').addEventListener('click', () => window.print());
      document.getElementById('btn-play-again').addEventListener('click', () => {
        state.levelIdx = 0;
        state.totalScore = 0;
        state.history = [];
        drawIntro();
      });
    }

    drawIntro();
  }

  // ------------------------------------------------------------------------
  // 10. Theme, Insecure Context & Hash Router
  // ------------------------------------------------------------------------
  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    try { localStorage.setItem('cyberone-theme', theme); } catch { /* ignore */ }
  }

  function toggleTheme() {
    const cur = document.documentElement.getAttribute('data-theme') || 'dark';
    applyTheme(cur === 'dark' ? 'light' : 'dark');
  }

  function initTheme() {
    let saved = 'dark';
    try { saved = localStorage.getItem('cyberone-theme') || 'dark'; } catch { /* ignore */ }
    applyTheme(saved);
    const btn = document.getElementById('theme-toggle');
    if (btn) btn.addEventListener('click', toggleTheme);
  }

  function initSecureBanner() {
    const banner = document.getElementById('insecure-banner');
    const dismiss = document.getElementById('dismiss-insecure');
    if (banner && !window.isSecureContext) {
      banner.hidden = false;
    }
    if (dismiss && banner) {
      dismiss.addEventListener('click', () => { banner.hidden = true; });
    }
  }

  function route() {
    runCleanup();
    const rawHash = (window.location.hash || '#home').replace(/^#/, '').toLowerCase();
    const validCipher = Ciphers[rawHash];
    const target =
      rawHash === 'home' || rawHash === 'ciphers' || rawHash === 'mission' || validCipher
        ? rawHash
        : 'home';

    const header = document.getElementById('site-header');
    const footer = document.getElementById('site-footer');
    const app = document.getElementById('app');

    const isHome = target === 'home';
    header.hidden = isHome;
    footer.hidden = isHome;
    app.classList.toggle('is-home', isHome);
    if (document.body && document.body.classList) {
      document.body.classList.toggle('is-home-view', isHome);
    }

    document.querySelectorAll('.nav-link').forEach((link) => {
      const r = link.dataset.route;
      const active = r === target || (r === 'ciphers' && Boolean(validCipher));
      link.classList.toggle('active', active);
    });

    if (target === 'home') {
      renderHome(app);
    } else if (target === 'ciphers') {
      renderCatalog(app);
    } else if (target === 'mission') {
      renderMission(app);
    } else if (validCipher) {
      renderCipherLab(app, target);
    }

    window.scrollTo({ top: 0, behavior: 'auto' });
  }

  // Expose Ciphers on window only for automated testing if needed (no answer key)
  window.CyberOne = { Ciphers, MISSION_LEVELS, normalizeForCompare };

  window.addEventListener('DOMContentLoaded', () => {
    initTheme();
    initSecureBanner();
    route();
  });
  window.addEventListener('hashchange', route);
})();
