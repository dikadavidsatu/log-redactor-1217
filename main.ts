// Fastest Log Secret Redactor: Mask PII & Keys
//
// Semantics are exactly the brief's three ordered replacements:
//   (1) /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g            -> [KEY]
//   (2) /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   (3) /\b(?:\d{4}[- ]?){3}\d{4}\b/g                -> [CARD]
// each pass seeing the text the previous pass wrote. Two ideas make it fast
// without changing a single output byte:
//
// * Latin-1 instead of UTF-8. Every character the three patterns can match
//   (or that counts as a word character for \b) is ASCII, and the input is
//   valid UTF-8, so each non-ASCII character is a run of bytes >= 0x80 that
//   no pattern touches. Reading and writing as latin1 maps byte b to code
//   point b, so matches, boundaries and untouched bytes are identical to
//   the UTF-8 reading, while skipping decode/encode work entirely.
//
// * The email pass is anchored on '@'. Run as a regex, pass (2) dominates
//   the whole program: at every position inside a run of local-part
//   characters the engine consumes the run, fails to find '@', and
//   backtracks, which is quadratic in run length over ordinary log text.
//   Instead we jump from '@' to '@' with indexOf and settle each candidate
//   directly, which is linear. The candidate logic mirrors the regex:
//   - a match's local part is the maximal run of [A-Za-z0-9._%+-] ending
//     at the '@' (leftmost match takes the whole run), clamped to where
//     the previous match ended, because the regex search resumes there;
//   - the domain part [A-Za-z0-9.-]+\.[A-Za-z]{2,} backtracks from the
//     longest domain run, so it ends at the rightmost dot that has at
//     least one domain character before it and at least two letters
//     after it, taking the whole letter run after that dot;
//   - a failed '@' can never produce a match with a shorter local part
//     (the domain outcome does not depend on where the local part
//     starts), so moving on to the next '@' loses nothing;
//   - an '@' with no local-part character before it can never match
//     either, so its domain is not scanned at all (bare @mentions are
//     common in logs and the scan was pure waste there).
//   Matches are accumulated by string concatenation instead of a parts
//   array plus join: V8 keeps the result as a rope of slices, and the
//   flattening the card pass then forces is a single memcpy, cheaper
//   than building and joining thousands of part strings.
//   Passes (1) and (3) stay as regex replaces: V8's engine beats a
//   hand-written scanner for both. Pass (1) uses a non-capturing group
//   (the capture was never read) and is skipped entirely when the text
//   contains no '_' at all — every key prefix ends in '_', and the
//   single-character includes() scan is a memchr that costs ~nothing
//   when an underscore turns up early, while saving the whole regex
//   pass on underscore-free text. Pass (3) is written with the gaps
//   before groups 2-4 instead of after groups 1-3; that is the same
//   language with the same match extents (16 digits, each of the three
//   gaps empty or one '-'/' '), and it measures slightly faster.

import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

// Character classes for the email pass as bit flags: 1 = local-part char
// [A-Za-z0-9._%+-], 2 = domain char [A-Za-z0-9.-], 4 = letter [A-Za-z].
// Code points >= 128 belong to none of them.
const cls = new Uint8Array(128);
for (let c = 48; c < 58; c++) cls[c] = 3; // 0-9: local + domain
for (let c = 65; c < 91; c++) cls[c] = 7; // A-Z: local + domain + letter
for (let c = 97; c < 123; c++) cls[c] = 7; // a-z: local + domain + letter
cls[37] = 1; // %
cls[43] = 1; // +
cls[45] = 3; // -
cls[46] = 3; // .
cls[95] = 1; // _

function redactEmails(s) {
  const n = s.length;
  let out = null; // accumulated output; null until the first match
  let last = 0; // start of the not-yet-copied tail
  let pos = 0; // regex search resumes here
  for (;;) {
    const at = s.indexOf('@', pos);
    if (at < 0) break;
    // Local part: maximal run of local chars ending at `at`, not
    // reaching back before `pos`.
    let start = at;
    while (start > pos) {
      const c = s.charCodeAt(start - 1);
      if (c < 128 && (cls[c] & 1)) start--;
      else break;
    }
    // No local part: this '@' cannot match whatever follows it, so
    // don't scan the would-be domain at all.
    if (start === at) {
      pos = at + 1;
      continue;
    }
    // Domain: scan the maximal run of domain chars after `at`,
    // remembering the rightmost usable dot.
    let dot = -1;
    for (let j = at + 1; j < n; j++) {
      const c = s.charCodeAt(j);
      if (c >= 128 || !(cls[c] & 2)) break;
      if (c === 46 && j > at + 1) {
        const c1 = s.charCodeAt(j + 1);
        const c2 = s.charCodeAt(j + 2);
        if (c1 < 128 && (cls[c1] & 4) && c2 < 128 && (cls[c2] & 4)) dot = j;
      }
    }
    if (dot >= 0) {
      let end = dot + 1;
      while (end < n) {
        const c = s.charCodeAt(end);
        if (c < 128 && (cls[c] & 4)) end++;
        else break;
      }
      out = (out === null ? '' : out) + s.slice(last, start) + '[EMAIL]';
      last = end;
      pos = end;
    } else {
      pos = at + 1;
    }
  }
  if (out === null) return s;
  return out + s.slice(last);
}

function redact(text) {
  // Every key prefix ends in '_': no underscore, no possible key.
  if (text.includes('_')) {
    text = text.replace(/(?:sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]');
  }
  text = redactEmails(text);
  text = text.replace(/\b\d{4}(?:[- ]?\d{4}){3}\b/g, '[CARD]');
  return text;
}

// Grading: the only file in /input is <id>.in; write /output/<id>.out.
// With no /input (the brief's sample check), read stdin and write stdout.
let name = null;
try {
  name = readdirSync('/input')[0] || null;
} catch {
  name = null;
}
if (name === null) {
  writeFileSync(1, redact(readFileSync(0, 'latin1')), 'latin1');
} else {
  const out = name.endsWith('.in') ? name.slice(0, -3) + '.out' : name + '.out';
  writeFileSync('/output/' + out, redact(readFileSync('/input/' + name, 'latin1')), 'latin1');
}
