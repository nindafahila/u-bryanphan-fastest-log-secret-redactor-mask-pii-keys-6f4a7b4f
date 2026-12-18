// Fastest Log Secret Redactor entry.
//
// The brief defines the transform as three global regex replacements
// in a fixed order: API keys, then emails, then card numbers, each
// pass reading the previous pass's output.  This program reproduces
// exactly those semantics, byte for byte, with two speed ideas:
//
//   * The log is handled as a latin1 string, one byte per character.
//     Every pattern character is ASCII and the input is valid UTF-8,
//     so non-ASCII bytes pass through untouched while all scanning
//     stays on cheap one-byte strings.
//   * The email pass is a hand-written scan anchored on '@' instead
//     of the regex, whose domain part backtracks heavily on log text
//     full of dotted hostnames.  The scan below is equivalent: the
//     local part is the maximal run of local characters ending at
//     the '@' (greedy matching cannot give any of it back, because
//     the next character must be '@'), and the domain ends at the
//     rightmost dot that still has a domain character before it and
//     at least two letters after it, which is where regex
//     backtracking from the greedy domain run lands.
import { chmodSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const KEY_RE = /[sp]k_[-\w]{12,}|mfk_[-\w]{12,}/g;
const CARD_RE = /\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g;

// Character-class tables indexed by byte value.
const LOCAL = new Uint8Array(256);
const DOMAIN = new Uint8Array(256);
const LETTER = new Uint8Array(256);
for (let c = 48; c <= 57; c++) { LOCAL[c] = 1; DOMAIN[c] = 1; }
for (let c = 65; c <= 90; c++) { LOCAL[c] = 1; DOMAIN[c] = 1; LETTER[c] = 1; }
for (let c = 97; c <= 122; c++) { LOCAL[c] = 1; DOMAIN[c] = 1; LETTER[c] = 1; }
for (const ch of '._%+-') LOCAL[ch.charCodeAt(0)] = 1;
DOMAIN[45] = 1; // '-'
DOMAIN[46] = 1; // '.'

function maskEmails(text) {
  const parts = [];
  let copied = 0; // text[0..copied) is already emitted
  let search = 0; // matches must start at or after here
  for (;;) {
    const at = text.indexOf('@', search);
    if (at < 0) break;
    // Local part: maximal run of local characters ending at the '@',
    // never reaching back into already-emitted text.
    let start = at;
    while (start > copied && LOCAL[text.charCodeAt(start - 1)]) start--;
    if (start === at) { search = at + 1; continue; }
    // Domain run: maximal stretch of domain characters after '@'.
    let runEnd = at + 1;
    while (runEnd < text.length && DOMAIN[text.charCodeAt(runEnd)]) runEnd++;
    // Rightmost usable dot inside the run.
    let end = -1;
    for (let dot = runEnd - 1; dot > at + 1; dot--) {
      if (text.charCodeAt(dot) !== 46) continue;
      let letters = 0;
      while (dot + 1 + letters < runEnd &&
             LETTER[text.charCodeAt(dot + 1 + letters)]) letters++;
      if (letters >= 2) { end = dot + 1 + letters; break; }
    }
    if (end < 0) { search = at + 1; continue; }
    parts.push(text.slice(copied, start), '[EMAIL]');
    copied = end;
    search = end;
  }
  if (copied === 0) return text;
  parts.push(text.slice(copied));
  return parts.join('');
}

function main() {
  const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
  const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
  const name = readdirSync(inDir).find((f) => f.endsWith('.in'));
  const raw = readFileSync(join(inDir, name), 'latin1');
  const noKeys = raw.replace(KEY_RE, '[KEY]');
  const masked = maskEmails(noKeys).replace(CARD_RE, '[CARD]');
  const outPath = join(outDir, name.slice(0, -3) + '.out');
  writeFileSync(outPath, masked, 'latin1');
  chmodSync(outPath, 0o644);
}

main();
