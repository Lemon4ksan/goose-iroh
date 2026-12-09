# Task runner recipes for goose-iroh

set windows-shell := ["powershell.exe", "-NoLogo", "-ExecutionPolicy", "Bypass", "-Command"]

ext := if os_family() == "windows" { ".exe" } else { "" }

# List available recipes
default:
    @just --list

# Typecheck workspace, umbrella package, apps, examples, interop, and LIT test suites
check:
    goose check --offline workspace.goose
    goose check --offline iroh.goose
    goose check --offline apps/iroh_relayd.goose
    goose check --offline apps/iroh_cli.goose
    goose check --offline apps/iroh_agentd.goose
    goose check --offline apps/iroh_dnsd.goose
    goose check --offline examples/echo.goose
    goose check --offline examples/relay_discovery_echo.goose
    goose check --offline examples/ai_agent_demo.goose
    goose check --offline interop/goose_peer.goose
    goose check --offline bench/iroh_profiling_benchmark.goose
    goose check --offline fuzz/c_fuzz_entry.goose
    goose check --offline fuzz/iroh_fuzz.goose
    python scripts/test_lit.py --check-only

# Run profiling cycle benchmark suite
bench:
    goose-lit profile bench/iroh_profiling_benchmark.goose

# Run SanCov fuzz smoke harness across all wire targets
fuzz runs="1000":
    python scripts/run_fuzz.py fuzz/c_fuzz_entry.goose --runs {{ runs }}

# Run continuous batch SanCov fuzzing (max_batches=0 runs 24/7 until crash/timeout)
fuzz-cont batch_runs="25000" max_batches="0":
    python scripts/run_fuzz.py fuzz/c_fuzz_entry.goose --runs 0 --batch-runs {{ batch_runs }} --max-batches {{ max_batches }}

# Run native Goose LIT test suites via goose-lit
test pattern="*":
    python scripts/test_lit.py "{{ pattern }}"

# Run native Goose LIT test suites matching a pattern
lit pattern="*":
    python scripts/test_lit.py "{{ pattern }}"

# Enforce unified quality gate on a file (format, check, G-CRAP)
gate target max_gcrap="25":
    goose-lit verify "{{ target }}" --max-gcrap {{ max_gcrap }}

# Enforce G-CRAP regression ratchet against .lit/baseline
ratchet:
    goose-lit crap . --baseline .lit/baseline --delta 5.0

# Run static G-CRAP complexity radar
crap target="." threshold="25.0":
    goose-lit crap "{{ target }}" --threshold {{ threshold }}

# Save static G-CRAP baseline
save-baseline:
    goose-lit crap . --save-baseline .lit/baseline

# Run static cycles-vs-SLOC scan with Goose compiler smells breakdown
sloc target=".":
    goose-lit sloc "{{ target }}" --smells

# Enforce local SLOC, anti-packing, and compiler-smell ratchet
sloc-ratchet:
    goose-lit sloc . --baseline .lit/sloc-baseline --check-packing --check-smells --sloc-delta 0

# Save static SLOC baseline
sloc-save:
    goose-lit sloc . --check-packing --save-baseline .lit/sloc-baseline

# Enforce strict code clarity and anti-bloat invariants
lint-invariants target="":
    python scripts/lint_invariants.py {{ if target == "" { "--staged" } else { "--target-file " + target } }} --strict-examples

# Format all Goose source files
fmt:
    goose format iroh.goose workspace.goose apps base bench blobs endpoint examples fuzz interop lookup net_report protocol relay tests

# Verify Goose source formatting without modifying files
fmt-check:
    goose format --check iroh.goose workspace.goose apps base bench blobs endpoint examples fuzz interop lookup net_report protocol relay tests

# Check SPDX Apache-2.0 license headers
license-check:
    python tools/licensing.py --check

# Apply missing SPDX Apache-2.0 license headers
license-fix:
    python tools/licensing.py --fix

# Lint Python tooling with Ruff
lint:
    ruff check scripts/ tools/ tests/lit/ interop/

# Lint Markdown documentation with goosemarklint
md-lint *paths=".":
    goosemarklint check {{ paths }}

# Format Markdown documentation with goosemarklint
md-fmt *paths=".":
    goosemarklint fmt {{ paths }}

# Verify Markdown formatting without modifying files
md-fmt-check *paths=".":
    goosemarklint fmt --check {{ paths }}

# Configure git to use repository pre-commit hooks
install-hooks:
    git config core.hooksPath .githooks
