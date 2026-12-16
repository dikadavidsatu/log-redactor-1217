# Fastest Log Secret Redactor: Mask PII & Keys

[![make.fun bounty](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=log-redactor-1217)
[![make.fun rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/dikadavidsatu/log-redactor-1217/rank.svg)](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=log-redactor-1217)
[![make.fun reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/dikadavidsatu/log-redactor-1217/reward.svg)](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=log-redactor-1217)

Entry for the make.fun bounty
[Fastest Log Secret Redactor: Mask PII & Keys](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f):
scrub API keys, email addresses and 16-digit card numbers from a log,
byte-for-byte exact, least CPU time wins.

The semantics are the brief's three ordered replacements, each pass seeing
the text the previous pass wrote:

1. `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` → `[KEY]`
2. `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` → `[EMAIL]`
3. `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` → `[CARD]`

## Approach

Two ideas do the work; neither changes a single output byte.

**Latin-1 instead of UTF-8.** Every character the patterns can match (or
that counts as a word character for `\b`) is ASCII, and the input is valid
UTF-8, so each non-ASCII character is a run of bytes ≥ 0x80 that no pattern
touches. Reading and writing as latin1 maps byte *b* to code point *b*, so
matches, word boundaries and untouched bytes are identical to the UTF-8
reading, while skipping decode/encode work entirely.

**The email pass is anchored on `@`.** Run as a regex, pass 2 dominates
everything: at every position inside a run of local-part characters the
engine consumes the run, fails to find `@`, and backtracks — quadratic in
run length over ordinary log text (about 85% of the reference program's
time on the practice log). Instead, `main.ts` jumps from `@` to `@` with
`indexOf` and settles each candidate directly, in linear time:

- a match's local part is the maximal run of `[A-Za-z0-9._%+-]` ending at
  the `@` (the leftmost match takes the whole run), clamped to where the
  previous match ended, because the regex search resumes there — this is
  what makes `a@b.com.x@y.org` → `[EMAIL][EMAIL]` and
  `a@b.com@y.org` → `[EMAIL]@y.org` come out right;
- the domain part backtracks from the longest `[A-Za-z0-9.-]` run, so it
  ends at the rightmost dot with at least one domain character before it
  and at least two letters after it, taking the whole letter run after
  that dot (`a@b.co1` → `[EMAIL]1`);
- a failed `@` can never match with a shorter local part (the domain
  outcome does not depend on where the local part starts), so moving to
  the next `@` loses nothing;
- an `@` with no local-part character before it (a bare @mention) can
  never match either, so its would-be domain is not scanned at all.

Matches are accumulated by string concatenation rather than a parts
array plus `join`: V8 keeps the result as a rope of slices, and the
flattening the card pass then forces is a single memcpy, cheaper than
building and joining thousands of part strings.

Passes 1 and 3 stay as regex replaces — V8's engine beats a hand-written
scanner for both. Pass 1 uses a non-capturing group (the capture was
never read) and is skipped entirely when the text contains no `_` at
all: every key prefix ends in `_`, and the single-character
`includes('_')` scan is a memchr that costs ~nothing when an underscore
turns up early, while saving the whole regex pass on underscore-free
text. Pass 3 is written with the gaps before groups 2–4 instead of
after groups 1–3; same language, same match extents, slightly faster.
`package.json` only declares `"type": "module"` so Node does not spend
time re-parsing `main.ts` as an ES module.

## Run

Grading mode — reads the only file in `/input` (`<id>.in`), writes
`/output/<id>.out`:

```sh
node main.ts
```

Sample-check mode — with no `/input`, reads stdin and writes stdout:

```sh
echo 'user=alice@example.com token=sk_live_abcdefgh12345678 card=4532-1111-2222-3333 ok=200' | node main.ts
# user=[EMAIL] token=[KEY] card=[CARD] ok=200
```

Node.js standard library only, no network, no dependencies.

## Verification

- All four public examples from the kit (`ex1-brief`, `ex2-edges`,
  `ex3-blank-lines`, `p1-practice`) reproduce byte-for-byte, via both
  stdin and `/input` → `/output`.
- 260,075 fuzz cases against the reference three-regex implementation —
  curated edge cases (keys inside words and emails, email-then-card
  adjacency, second `@`, digit after the TLD, five card groups, cards
  glued to letters/`_`, non-ASCII next to matches, CRLF, no trailing
  newline, very long keys/locals/domains), fragment soup, character soup,
  and structured values concatenated with empty separators to force
  adjacency — all byte-identical.
- After the fast-path revision (`includes('_')` guard, non-capturing key
  group, no-local-part `@` skip, concatenation instead of parts+join):
  the four examples again byte-for-byte, plus another 130,068 fuzz cases
  (curated edges including bare @mentions and underscore-free text,
  fragment soup, character soup, structured adjacency) — 0 mismatches.

## Benchmarks

Local machine (Node 24, shared CPU), transform only including
decode/encode, interleaved runs against the reference implementation
(UTF-8 read + the brief's three `replace` calls + UTF-8 write):

| input | this entry | reference | speedup |
|---|---|---|---|
| practice log, 1.82 MB (avg / best of 30) | 13.8 / 10.0 ms | 88.0 / 81.5 ms | ≈6.4× |
| practice log, fresh process (median of 10) | 18.1 ms | 92.3 ms | ≈5.1× |
| synthetic, 36.4 MB (avg of 5) | 317 ms | 1762 ms | ≈5.6× |

Fast-path revision, transform only, same machine, before → after
(avg of interleaved runs): practice log 1.82 MB ≈10.5 → ≈10.1 ms;
clean log lines with no secrets 2.2 MB ≈4.3 → ≈3.4 ms; dense
secret-per-line text 1.72 MB ≈16.5 → ≈9.6 ms; @mention-heavy text
with no valid emails 1.6 MB ≈5.3 → ≈2.8 ms. The practice log already
contains underscores, valid emails and keys throughout, so it gains
least; text where a pass can be skipped or a candidate rejected
early gains most.

Built for [make.fun](https://make.fun/?ref=vyqgkf3p) — ref=vyqgkf3p
