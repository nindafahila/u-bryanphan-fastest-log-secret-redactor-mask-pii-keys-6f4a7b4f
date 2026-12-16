import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

// Fastest log secret redactor.
//
// The three replacements must happen in the brief's order, each pass seeing
// what the earlier pass wrote:
//   1. /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g            -> [KEY]
//   2. /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   3. /\b(?:\d{4}[- ]?){3}\d{4}\b/g                -> [CARD]
//
// Byte preservation: the input is valid UTF-8 and every character the
// patterns name is ASCII, so the text is handled as latin1 (one byte per
// character). Non-ASCII bytes pass through untouched and the output is
// byte-for-byte the input with only the matches replaced. Latin1 also keeps
// the string one-byte, which makes every scan below cheaper than UTF-8
// decoding and re-encoding.
//
// Pass 1 (keys) and pass 3 (cards) are single regex replaces, written in
// equivalent forms V8 runs faster: [-\w] is [A-Za-z0-9_-], and \d\d\d\d is
// \d{4}. Pass 2 is the expensive one as a regex (the domain part backtracks
// over every dotted word in the log), so emails are found with an
// @-anchored scan that reproduces the regex exactly:
//   - the local part is the maximal run of [A-Za-z0-9._%+-] ending at '@'
//     (the regex's greedy local part cannot give characters back, because
//     the character after it must be '@', which is not a local character);
//   - the domain is the maximal run of [A-Za-z0-9.-] after '@', and the
//     regex's backtracking picks the rightmost '.' in that run that has at
//     least one domain character before it and at least two letters after
//     it; the match then ends after all consecutive letters.
//   - if that '@' yields no match, no later start inside the same local run
//     can match either (same '@', same domain), so the scan moves on; a
//     match resumes the search right after it, as the g flag does.

const LOC = new Uint8Array(256);
const DOM = new Uint8Array(256);
const ALP = new Uint8Array(256);
for (let c = 0; c < 256; c++) {
  const alpha = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  const digit = c >= 48 && c <= 57;
  ALP[c] = alpha ? 1 : 0;
  LOC[c] = alpha || digit || c === 46 || c === 95 || c === 37 || c === 43 || c === 45 ? 1 : 0;
  DOM[c] = alpha || digit || c === 46 || c === 45 ? 1 : 0;
}

function redactEmails(s: string): string {
  let out: string[] | null = null;
  let last = 0;
  let pos = 0;
  const n = s.length;
  for (;;) {
    const at = s.indexOf('@', pos);
    if (at < 0) break;
    let ls = at;
    while (ls > last && LOC[s.charCodeAt(ls - 1)]) ls--;
    if (ls === at) {
      pos = at + 1;
      continue;
    }
    let de = at + 1;
    while (de < n && DOM[s.charCodeAt(de)]) de++;
    let end = -1;
    for (let d = de - 1; d > at + 1; d--) {
      if (s.charCodeAt(d) !== 46) continue; // '.'
      let t = d + 1;
      while (t < de && ALP[s.charCodeAt(t)]) t++;
      if (t - d >= 3) {
        end = t;
        break;
      }
    }
    if (end < 0) {
      pos = at + 1;
      continue;
    }
    if (!out) out = [];
    out.push(s.slice(last, ls), '[EMAIL]');
    last = end;
    pos = end;
  }
  if (!out) return s;
  out.push(s.slice(last));
  return out.join('');
}

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const name = readdirSync(inDir)[0];
const text = readFileSync(inDir + '/' + name, 'latin1');
const redacted = redactEmails(
  text.replace(/[sp]k_[-\w]{12}[-\w]*|mfk_[-\w]{12}[-\w]*/g, '[KEY]'),
).replace(/\b\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d\b/g, '[CARD]');
writeFileSync(outDir + '/' + name.replace(/\.in$/, '.out'), redacted, 'latin1');
