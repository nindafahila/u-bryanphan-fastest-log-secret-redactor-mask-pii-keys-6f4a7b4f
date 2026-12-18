// Fastest Log Secret Redactor.
//
// The brief fixes the transform as three global replacements in
// order -- API keys, emails, card numbers -- each pass reading the
// previous pass's output. This program keeps those exact semantics
// byte for byte, with two speed ideas:
//
//   * Work on a latin1 string, one byte per character. Every
//     pattern character is ASCII and the input is valid UTF-8, so
//     non-ASCII bytes flow through untouched while scanning stays
//     on cheap one-byte strings.
//   * Replace the email regex with a hand scan anchored on '@',
//     because the regex domain part backtracks badly on log text
//     full of dotted hostnames. The scan is equivalent: the local
//     part is the longest run of local characters ending at '@'
//     (greedy matching gives none of it back, since '@' must
//     follow), and the domain ends at the rightmost dot that has a
//     domain character before it and two or more letters after it,
//     exactly where regex backtracking from the greedy run lands.
import { chmodSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const KEY_PATTERN = /[sp]k_[-\w]{12,}|mfk_[-\w]{12,}/g;
const CARD_PATTERN = /\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g;

// Byte-indexed character-class tables for the email scan.
const IS_LOCAL = new Uint8Array(256);
const IS_DOMAIN = new Uint8Array(256);
const IS_LETTER = new Uint8Array(256);
for (let c = 48; c <= 57; c++) { IS_LOCAL[c] = 1; IS_DOMAIN[c] = 1; }
for (let c = 65; c <= 90; c++) { IS_LOCAL[c] = 1; IS_DOMAIN[c] = 1; IS_LETTER[c] = 1; }
for (let c = 97; c <= 122; c++) { IS_LOCAL[c] = 1; IS_DOMAIN[c] = 1; IS_LETTER[c] = 1; }
for (const ch of '._%+-') IS_LOCAL[ch.charCodeAt(0)] = 1;
IS_DOMAIN[45] = 1; // '-'
IS_DOMAIN[46] = 1; // '.'

function maskEmails(text) {
  const chunks = [];
  let emitted = 0; // text[0..emitted) is already in chunks
  let searchFrom = 0; // next match must start at or after here
  for (;;) {
    const at = text.indexOf('@', searchFrom);
    if (at < 0) break;
    // Local part: longest local-character run ending at '@',
    // never reaching back into text already emitted.
    let start = at;
    while (start > emitted && IS_LOCAL[text.charCodeAt(start - 1)]) start--;
    if (start === at) { searchFrom = at + 1; continue; }
    // Domain run: longest domain-character stretch after '@'.
    let runEnd = at + 1;
    while (runEnd < text.length && IS_DOMAIN[text.charCodeAt(runEnd)]) runEnd++;
    // Rightmost usable dot inside that run.
    let end = -1;
    for (let dot = runEnd - 1; dot > at + 1; dot--) {
      if (text.charCodeAt(dot) !== 46) continue;
      let letters = 0;
      while (dot + 1 + letters < runEnd &&
             IS_LETTER[text.charCodeAt(dot + 1 + letters)]) letters++;
      if (letters >= 2) { end = dot + 1 + letters; break; }
    }
    if (end < 0) { searchFrom = at + 1; continue; }
    chunks.push(text.slice(emitted, start), '[EMAIL]');
    emitted = end;
    searchFrom = end;
  }
  if (emitted === 0) return text;
  chunks.push(text.slice(emitted));
  return chunks.join('');
}

function main() {
  const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
  const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
  const name = readdirSync(inDir).find((f) => f.endsWith('.in'));
  const raw = readFileSync(join(inDir, name), 'latin1');
  // Pass order is part of the spec: keys, then emails, then cards.
  const withoutKeys = raw.replace(KEY_PATTERN, '[KEY]');
  const withoutEmails = maskEmails(withoutKeys);
  const masked = withoutEmails.replace(CARD_PATTERN, '[CARD]');
  const outPath = join(outDir, name.slice(0, -3) + '.out');
  writeFileSync(outPath, masked, 'latin1');
  chmodSync(outPath, 0o644);
}

main();
