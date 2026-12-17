# Fastest Log Secret Redactor: Mask PII & Keys

[![make.fun · u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/ardanfthllh/log-secret-redactor/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/ardanfthllh/log-secret-redactor/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Entry for the [make.fun](https://make.fun) competition **Fastest Log Secret Redactor: Mask PII & Keys** ($2, closes 20 Dec 2026 13:00 WIB).

The task: scrub a raw log (up to 4 MiB) byte for byte, replacing in exact order API keys `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` with `[KEY]`, then emails `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` with `[EMAIL]`, then 16-digit cards `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` with `[CARD]`, leaving every other byte untouched. Among entries that pass every hidden test, the least CPU time wins.

## How it works

`main.ts` (Node.js 22, standard library only, no network) reads the one file in `/input` (or `$MAKEFUN_INPUT_DIR` / `$INPUT_DIR`) and writes `/output/<id>.out` (or `$MAKEFUN_OUTPUT_DIR` / `$OUTPUT_DIR`). Repeated runs write identical bytes.

- **Latin1 bytes.** Each byte is one char; non-ASCII bytes are non-word chars exactly as the ASCII-only patterns see them, so CRLF, a missing final newline and multi-byte characters pass through intact with no UTF-8 decode/encode.
- **Keys and cards** use the native regex engine; the key pattern is factored to `(?:s|p|mf)k_[\w-]{12,}`, the same language.
- **Emails anchored on `@`.** The email pattern's greedy local part is retried at every position of every word (~68 ms of the ~83 ms reference transform on the 1.8 MB practice log). Instead only the domain half `/@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` is exec'd natively and each hit's local part is resolved by scanning back over the maximal local-char run before the `@` — exactly the match the full pattern picks, including empty-local-part hits like `@b.com@y.org` resuming after their `@`.

## Run it

```sh
node main.ts
cat /output/<id>.out
```

To run it locally without the grader's mounted `/input` and `/output`, point it elsewhere:

```sh
MAKEFUN_INPUT_DIR=./in MAKEFUN_OUTPUT_DIR=./out node main.ts
```
