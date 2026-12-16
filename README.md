# Fastest Log Secret Redactor: Mask PII & Keys

Entry for the make.fun bounty
`u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f`.

`main.ts` (Node 22, standard library only) reads the one file in `/input`
(or `$MAKEFUN_INPUT_DIR`) and writes the sanitized text to `/output`
(or `$MAKEFUN_OUTPUT_DIR`), replacing in the brief's exact order:

1. API tokens `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` -> `[KEY]`
2. Email addresses `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` -> `[EMAIL]`
3. Card sequences `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` -> `[CARD]`

The text is handled as latin1 so every non-matching byte is preserved
exactly. Keys and cards are single regex replaces in equivalent faster
forms; emails use an @-anchored scan that reproduces the email regex's
leftmost/greedy semantics without its domain backtracking. See the comments
in `main.ts` for the equivalence argument.

[![make.fun · u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/nindafahila/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/nindafahila/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Bounty page: https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f
