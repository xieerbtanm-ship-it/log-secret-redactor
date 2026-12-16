// Fastest Log Secret Redactor: mask API keys, emails, and card numbers.
//
// Reads the single /input/<id>.in file and writes /output/<id>.out,
// applying three replacements in the bounty's exact order, each over the
// whole text left by the previous one:
//   1. API tokens   /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g        -> [KEY]
//   2. Emails       /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g
//                                                              -> [EMAIL]
//   3. Card numbers /\b(?:\d{4}[- ]?){3}\d{4}\b/g             -> [CARD]
// Every other byte is left untouched.
//
// Speed notes:
// - The file is decoded as latin1 and written back as latin1, so bytes
//   round-trip exactly. Every character the three patterns can match is
//   ASCII, and every non-ASCII byte becomes a character outside
//   [A-Za-z0-9_], exactly as a decoded non-ASCII character behaves for
//   these patterns (including \b), so the result is byte-for-byte the
//   same as working on the UTF-8 text — without paying for UTF-8
//   decode/encode of a multi-megabyte log.
// - Passes 1 and 3 are the patterns above as global regex replaces
//   (pass 1 with a non-capturing group, pass 3 unrolled; both are the
//   same matches).
// - Pass 2 is a hand-written scan with identical semantics, because the
//   email regex backtracks badly: at every position inside a long run of
//   local-part characters with no '@' after it, the engine consumes the
//   run and gives it back one character at a time. The scan below
//   instead jumps from '@' to '@' with indexOf. For each '@', the only
//   possible match using it starts at the beginning of the run of
//   local-part characters immediately before it (a shorter local part
//   would need an '@' inside that run), and the greedy domain part
//   [A-Za-z0-9.-]+\.[A-Za-z]{2,} ends at the last dot in the domain run
//   that has at least two letters after it, taking all of those letters.
//   '@' candidates are tried left to right and scanning resumes right
//   after each match, which is exactly the leftmost, non-overlapping
//   order of a global replace.
//
// INPUT_DIR / OUTPUT_DIR environment variables may override the default
// directories (used only for local testing; grading uses the defaults).

import { readdirSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';

// Character-class tables indexed by latin1 code (0-255).
const LOCAL = new Uint8Array(256); // [A-Za-z0-9._%+-]
const DOMAIN = new Uint8Array(256); // [A-Za-z0-9.-]
const LETTER = new Uint8Array(256); // [A-Za-z]
for (let c = 0; c < 256; c++) {
  const digit = c >= 48 && c <= 57;
  const letter = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  LETTER[c] = letter ? 1 : 0;
  LOCAL[c] =
    digit || letter || c === 46 || c === 95 || c === 37 || c === 43 || c === 45
      ? 1
      : 0;
  DOMAIN[c] = digit || letter || c === 46 || c === 45 ? 1 : 0;
}

// Pass 2: replace every match of
// /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g with '[EMAIL]'.
function redactEmails(s: string): string {
  const n = s.length;
  let pos = 0; // resume position: end of the last match
  let copied = 0; // start of the segment not yet copied to the output
  let pieces: string[] | null = null;
  let at = s.indexOf('@');
  while (at !== -1) {
    // Local part: the run of LOCAL characters ending just before '@',
    // not starting before the resume position.
    let start = at;
    while (start > pos && LOCAL[s.charCodeAt(start - 1)]) start--;
    if (start < at) {
      // Domain run: maximal run of DOMAIN characters after '@'.
      let runEnd = at + 1;
      while (runEnd < n && DOMAIN[s.charCodeAt(runEnd)]) runEnd++;
      // Greedy [A-Za-z0-9.-]+ backtracks to the last dot that still
      // leaves at least one domain character before it and at least two
      // letters after it.
      let dot = -1;
      for (let j = at + 2; j < runEnd - 2; j++) {
        if (
          s.charCodeAt(j) === 46 && // '.'
          LETTER[s.charCodeAt(j + 1)] &&
          LETTER[s.charCodeAt(j + 2)]
        ) {
          dot = j;
        }
      }
      if (dot !== -1) {
        // [A-Za-z]{2,} takes every consecutive letter after the dot.
        let end = dot + 1;
        while (end < runEnd && LETTER[s.charCodeAt(end)]) end++;
        if (pieces === null) pieces = [];
        pieces.push(s.slice(copied, start), '[EMAIL]');
        copied = end;
        pos = end;
        at = s.indexOf('@', pos);
        continue;
      }
    }
    at = s.indexOf('@', at + 1);
  }
  if (pieces === null) return s;
  pieces.push(s.slice(copied));
  return pieces.join('');
}

const inputDir = process.env.INPUT_DIR || '/input';
const outputDir = process.env.OUTPUT_DIR || '/output';

const name = readdirSync(inputDir).find((entry) => entry.endsWith('.in'));
if (!name) {
  throw new Error(`no .in file found in ${inputDir}`);
}

const text = readFileSync(`${inputDir}/${name}`, 'latin1');

const redacted = redactEmails(
  text.replace(/(?:sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]'),
).replace(/\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g, '[CARD]');

mkdirSync(outputDir, { recursive: true });
writeFileSync(`${outputDir}/${name.slice(0, -3)}.out`, redacted, 'latin1');
