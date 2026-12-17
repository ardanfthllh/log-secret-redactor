// Fastest Log Secret Redactor: Mask PII & Keys (Node 22, stdlib only, make.fun).
//
// Reads the one *.in file in /input (or $MAKEFUN_INPUT_DIR / $INPUT_DIR),
// writes the sanitized text to /output/<id>.out (or $MAKEFUN_OUTPUT_DIR /
// $OUTPUT_DIR), byte for byte apart from the replacements, in the brief's
// exact order: API keys, then emails, then 16-digit cards.
//
// Speed notes (measured on the 1.8 MB practice log):
// - The file is handled as a latin1 string, so each byte is one char and
//   every non-ASCII byte (>= 128) is a non-word, non-matching char exactly
//   as the ASCII-only patterns see it; no UTF-8 decode/encode, and CRLF,
//   a missing final newline and multi-byte characters pass through intact.
// - Keys and cards use the native regex engine, with the key pattern
//   factored to (?:s|p|mf)k_[\w-]{12,} (the same language as
//   (sk|pk|mfk)_[A-Za-z0-9_-]{12,}).
// - Emails are NOT a plain regex replace: /[A-Za-z0-9._%+-]+@.../ retries
//   its greedy local part at every position of every word, which cost
//   ~68 ms of the ~83 ms reference transform on the practice log. Instead
//   the domain half, /@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, is exec'd natively
//   (it anchors on the rare '@'), and each hit's local part is resolved by
//   scanning back over the maximal run of local chars before the '@',
//   clipped at the previous match's end -- exactly the match the full
//   pattern picks, since the domain does not depend on where the local
//   part starts. A hit with an empty local part (e.g. "@b.com@y.org",
//   where the real email is "b.com@y.org") resumes the search just after
//   its '@' so a later '@' inside its domain can still match; a real
//   match resumes after its end. A hand-written byte scanner for the
//   whole email pass was faster warm but cost more total CPU cold
//   (JIT/GC), so the native exec loop is what ships.

import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';

// Local-part characters [A-Za-z0-9._%+-] for the scan back from '@'.
// Bytes >= 128 stay 0.
const LOCAL = new Uint8Array(256);
for (let c = 48; c <= 57; c++) LOCAL[c] = 1; // 0-9
for (let c = 65; c <= 90; c++) LOCAL[c] = 1; // A-Z
for (let c = 97; c <= 122; c++) LOCAL[c] = 1; // a-z
for (const ch of '._%+-') LOCAL[ch.charCodeAt(0)] = 1;

function redactEmails(s) {
  const re = /@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
  let pos = 0; // end of last match; text before it is already emitted
  let parts = null;
  let m;
  while ((m = re.exec(s)) !== null) {
    const a = m.index;
    // Local part: maximal run of local chars ending at a - 1, but a match
    // may not start before the previous match's end.
    let t = a;
    while (t > pos && LOCAL[s.charCodeAt(t - 1)]) t--;
    if (t === a) { re.lastIndex = a + 1; continue; } // empty local part
    if (!parts) parts = [];
    parts.push(s.slice(pos, t), '[EMAIL]');
    pos = a + m[0].length;
    re.lastIndex = pos;
  }
  if (!parts) return s;
  parts.push(s.slice(pos));
  return parts.join('');
}

const env = process.env;
const inDir = env.MAKEFUN_INPUT_DIR || env.INPUT_DIR || '/input';
const outDir = env.MAKEFUN_OUTPUT_DIR || env.OUTPUT_DIR || '/output';
const names = readdirSync(inDir);
const name = names.find((x) => x.endsWith('.in')) || names[0];
const inPath = (inDir.endsWith('/') ? inDir : inDir + '/') + name;
const outName = name.endsWith('.in') ? name.slice(0, -3) + '.out' : name + '.out';
const outPath = (outDir.endsWith('/') ? outDir : outDir + '/') + outName;

const text = readFileSync(inPath, 'latin1');
const out = redactEmails(
  text.replace(/(?:s|p|mf)k_[\w-]{12,}/g, '[KEY]'),
).replace(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, '[CARD]');

try {
  writeFileSync(outPath, out, 'latin1');
} catch {
  mkdirSync(outDir, { recursive: true });
  writeFileSync(outPath, out, 'latin1');
}
