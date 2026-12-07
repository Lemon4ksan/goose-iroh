# Agent rules: workflow, static invariants, and geometry (Part 2 of 2)

This file (`.agents/AGENTS.md`) and root [`AGENTS.md`](file:///AGENTS.md) form
the two-part rulebook for `goose-iroh`.

## Commit conventions, PRs, and releases

- Follow Conventional Commits (`feat:`, `fix:`, `refactor:`, `perf:`, `style:`,
  `test:`, `chore:`, `ci:`).
- Automated releases run via `release-please`; never bump `version.txt` or
  `CHANGELOG.md` by hand.
- **PR template**: When creating a PR (`gh pr create`), fill every section of
  `.github/PULL_REQUEST_TEMPLATE.md`.

## Verification commands

Always observe exit code `0` before claiming completion:

```bash
just check
just lit
goose format --check .
python scripts/lint_invariants.py --strict-examples --check-dead-code
python tools/licensing.py --check
```

## Static invariants (Rules 1-19)

Enforced statically via [`scripts/lint_invariants.py`](file:///scripts/lint_invariants.py)
and [`.githooks/pre-commit`](file:///.githooks/pre-commit):

1. No pass-through wrappers, primitive/slice `type` aliases, `import ... as ...`,
   redundant 0-arg constructors, or dead unreferenced production functions.
2. Add `// Example:` doc blocks to cursor mutators, slice parsers, `parse_*`,
   `decode_*`, `extract_*`, `scan_*`, `pack_*`, `unpack_*`, and `escape_*`.
3. No boolean trap signatures (two or more consecutive `bool` parameters).
4. Zero dynamic `[>..]` allocations inside `for`/`while` loops.
5. Transactional cursor rollback on error for `idx: i64&` mutators returning
   `(..., bool)`.
6. Define wire constants as named `const` declarations citing specs/RFCs.
7. No obvious comments or `TODO`/`FIXME`/`HACK` placeholders.
8. Maintain linear Git history (no merge commits).
9. Prefer value returns over intermediate non-streaming out-parameters.
10. Use `const u8[:]` for text tokenizers and `core::ByteCursor`/`ByteBuilder`
    for binary length-prefixed wire codecs.
11. Use constant-time tag checks (`core::ct_eq_bytes`) and `secure_zeroize_*`.
12. Zero `[>..]` vectors in `*Frame`, `*Packet`, or `*WireHeader` structs.
13. Propagate capacity overflows (`try_push`/`try_append`), never drop silently.
14. No `find`/`contains` hacks on structured wire formats.
15. Never fall back to a valid enum variant when parsing unrecognized input.
16. Never hardcode constant seeds in nonce/ID generators.
17. Enforce explicit bounded capacities on untrusted ingress buffers.
18. Transactional `out: B&` hygiene (restore or clear on `false`).
19. Keep internal invariants synchronized across pool/bloom helpers.

## Formatting, `goosemarklint`, and style

- Goose lines: target 100 columns, hard limit 120 columns, 4 spaces, nesting
  depth <= 3 (`<= 16` spaces inside functions), loop functions <= 65 lines.
- Markdown lines: wrap prose, blockquotes, and list items at 80 columns; use
  sentence case headings, straight quotes, and `file:///` links. Check with
  `just md-lint` and `just md-fmt-check`.
