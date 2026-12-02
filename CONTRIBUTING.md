# Contributing

Thanks for looking. This project is small on purpose: a readable reference
implementation of one idea, that a model may propose findings but only verbatim
evidence may publish them.

## The one non-negotiable rule

No change may weaken this invariant:

> A finding is published only if its `pramana` is a non-empty, case-insensitive
> substring of the captured stdout of the command that actually ran.

If a pull request makes verification fuzzy, optional, tunable, or model-assisted,
it will be declined. That is the whole point of the repository.

## Ground rules

- Read-only commands only. Nothing in the allowlist may modify state.
- No shell. `strings.Fields` to argv, `exec.CommandContext`, no `sh -c`, ever.
- The allowlist lives in Rust and the presets live in Go. A new command requires
  both files plus a test, or it is a broken preset.
- Model output is untrusted input. It never reaches a file path, a command
  argument, or an HTML sink.
- Keep the dashboard a single self-contained HTML file. No CDN, no fonts, no
  analytics, no `innerHTML`.
- ASCII in source and docs where practical. Explain *why* in comments, not *what*.

## Before opening a pull request

Run these locally and paste the results in the PR description:

```bash
cd rust-guardian && cargo test && cargo build --release
cd ../go-gateway && gofmt -l . && go vet ./... && go build -o /tmp/gw .
cd ../python-ai && python -m py_compile main.py
cd .. && docker compose config --quiet
powershell -ExecutionPolicy Bypass -File scripts/validate.ps1   # Windows
```

`gofmt -l .` must print nothing. `cargo test` must pass all tests. Any new audit
preset needs at least one allow test and one rejection test.

## Adding a preset

1. `rust-guardian/src/main.rs` - add the exact normalized command to
   `ALLOWED_COMMANDS` and a unit test for it.
2. `go-gateway/main.go` - add a matching entry to `auditPresets`, with the
   identical command string.
3. Rebuild: `docker compose up --build -d`.
4. Run the preset from the dashboard and confirm the finding pramana fields are
   verbatim slices of `raw_stdout`.

## Reporting a security issue

Open a normal issue if it is a design discussion. Do not paste live host output,
credentials, tokens, or private paths into an issue. Redact `raw_stdout` first.

## Style

- Go: standard library, `gofmt`, errors wrapped with context.
- Rust: `cargo fmt`, no `unwrap` on user input paths.
- Python: type hints, Pydantic models with explicit `extra` policy, no bare
  `except`.
- Docs: explain the failure mode and the fix, not just the command.

## License

By contributing you agree that your work is licensed under the MIT License in
[LICENSE](LICENSE).
