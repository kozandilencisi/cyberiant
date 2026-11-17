# Encoding-Based Filter and WAF Bypass (and how to stop it)

A very common reason a blocklist filter or WAF fails: it matches the *literal* text of a
payload, but the application **decodes or transforms the input after the filter runs**, so an
encoded payload slips past the filter and is turned back into the dangerous value before use.

Classic example (authorized testing only):

```
GET /read?f=/etc/passwd            -> 403 (the filter sees the literal string "/etc/passwd")
GET /read?f=L2V0Yy9wYXNzd2Q=       -> 200 (base64 of "/etc/passwd"; the app base64-decodes it,
                                            then opens the file — the filter never saw it)
```

The payload is unchanged; only its *representation* changed. This is an evasion of a weak
signature, not a new vulnerability — the underlying flaw (here, path traversal / LFI) still has
to exist. It matters for assessments because a "403/blocked" result does **not** mean a target
is safe; the control may just be matching one encoding.

## Where the same idea applies

Any class where untrusted input is decoded, normalized or re-interpreted after a filter:

- **LFI / path traversal (CWE-22):** base64, URL-encoding (`%2e%2e%2f`), double URL-encoding
  (`%252e%252e%252f`), overlong/UTF-8, null bytes, mixed separators.
- **SQL injection (CWE-89):** URL/hex encoding, inline comments (`/**/`), case variation,
  `CHAR()`/`0x...` literals, whitespace alternates. (Parameterized queries defeat all of these.)
- **XSS (CWE-79):** HTML entities, URL-encoding, unicode escapes, `String.fromCharCode`, base64
  in `data:`/`atob()` sinks, case and tag/attribute variation.
- **SSTI:** encoded or concatenated template syntax to dodge a literal `{{`/`${` filter.
- **OS command injection (CWE-78):** base64 piped to a shell (`echo ... | base64 -d | sh`),
  `$IFS`, globbing and quote tricks to break up blocked tokens.
- **SSRF (CWE-918):** alternate IP encodings (decimal/octal/hex), URL-cred/`@` tricks,
  uncommon schemes — to dodge a destination blocklist.

Common encodings to be aware of: URL and double-URL, base64, hex/`0x`, HTML entities, unicode
(`\u`, overlong UTF-8), case changes, and whitespace/comment insertion. A single or double
decode mismatch between the filter and the app is the whole game.

## Why it works — and the real fix

The root cause is a **decode/validate ordering bug and reliance on blocklists.** Defend by
making the data you validate the same data the app will actually use:

- **Canonicalize first, then validate.** Fully decode and normalize input (resolve `..`, apply
  the real character set) **before** any security check, and validate the *canonical* form.
  Decode exactly once and reject input that is still encoded afterwards (no double-decode gap).
- **Prefer allow-lists over blocklists.** Validate against what is permitted (an exact set of
  filenames, an integer id, a strict pattern), not against a list of bad strings. Encoding
  tricks beat blocklists; they do not beat "must be one of these three values".
- **Fix the sink, not just the input.** The encodings above are powerless against the right
  structural defense: **parameterized queries** (SQLi), **safe file APIs + base-directory
  confinement** (LFI/traversal), **context-aware output encoding / framework auto-escaping**
  (XSS), **argument-vector exec with no shell** (command injection), and an **egress allow-list
  resolved after redirects** (SSRF).
- **Treat the WAF as defense-in-depth, not the control.** A WAF buys time and visibility; it is
  not a substitute for fixing the vulnerability. Assume it can be bypassed and test behind it.

For an assessor: when a payload is blocked, retry the *same* payload in other encodings before
concluding the target is not vulnerable — but only against systems you are authorized to test,
and keep it non-destructive (confirm, don't exploit or exfiltrate). For a defender: this is the
case for decode-then-canonicalize-then-allow-list, and for parameterization that makes the
encoding irrelevant.
