# Fastest Log Secret Redactor: Mask PII & Keys

[![make.fun bounty](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/xieerbtanm-ship-it/log-secret-redactor/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/xieerbtanm-ship-it/log-secret-redactor/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

An entry for the [make.fun](https://make.fun) bounty
["Fastest Log Secret Redactor: Mask PII & Keys"](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f):
scrub API keys, email addresses, and 16-digit card numbers from a log
file in pure Node, leaving every other byte untouched. Least CPU wins.

## How it works

`main.ts` reads the single `/input/<id>.in` file and writes
`/output/<id>.out`, applying three replacements in the bounty's exact
order, each over the whole text left by the previous one:

1. API tokens `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` → `[KEY]`
2. Emails `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` → `[EMAIL]`
3. Card numbers `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` → `[CARD]`

Two speed decisions, both byte-for-byte equivalent to the plain
three-`replace` reference:

- The file is decoded as latin1 and written back as latin1, so bytes
  round-trip exactly. Every character the patterns can match is ASCII,
  and every non-ASCII byte behaves like a decoded non-ASCII character
  for these patterns (including `\b`), so this skips UTF-8
  decode/encode of a multi-megabyte log for free.
- The email pass is a hand-written scan instead of a regex replace.
  The email regex backtracks badly inside long runs of local-part
  characters with no `@` after them (URLs, JSON, hashes), which made
  it roughly 85% of the reference's runtime on the practice log. The
  scan jumps from `@` to `@` with `indexOf`, expands the local part
  left and the domain run right, and reproduces the regex's leftmost,
  greedy semantics exactly (see the comments in `main.ts`). The key
  and card passes stay as global regex replaces, which are already
  fast.

On the 1.8 MB practice log the three passes together take roughly
15 ms of CPU in-process, versus roughly 95 ms for the plain
UTF-8 three-`replace` version on the same machine.

## How to run

```sh
node main.ts
```

This reads `/input/<id>.in` and writes `/output/<id>.out` (Node 22,
standard library only, no network). `INPUT_DIR` / `OUTPUT_DIR`
environment variables can override those directories for local
testing.

## License

MIT — see [LICENSE](LICENSE).
