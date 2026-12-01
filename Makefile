SHELL := bash

# Two kinds of targets:
# - hermetic ones (check, package, test-browser) build the flake's outputs, in the Nix sandbox;
# - the development loop (test, lint, …) runs inside the flake's dev shell. --ignore-env keeps the host's
#   environment (CARGO_*, RUSTFLAGS, …) out of it. Already inside `nix develop`? Then the commands run directly.
ifdef IN_NIX_SHELL
RUN := bash -c
else
RUN := nix develop --ignore-env --keep-env-var HOME --keep-env-var TERM --command bash -c
endif
NIX := nix --print-build-logs --max-jobs auto
SYSTEM = $(shell nix eval --impure --raw --expr builtins.currentSystem)

.PHONY: all check checks package test test-backend test-sdk test-browser lint fmt build clean

all: check

# Everything CI runs: every flake check (both packages, the Rust suite, the SDK's unit tests, the browser test and
# the VM tests, `vm` and `vm-s3`) in the Nix sandbox, and lint.
check: checks lint

checks:
	$(NIX) flake check

# Just the packages (building the backend still runs the Rust suite). result/ and result-1/ link to them.
package:
	$(NIX) build .#backend .#sdk

# ---------------------------------------------------------------- development loop (incremental, dev shell)

test: test-backend test-sdk

test-backend:
	$(RUN) 'cd backend && cargo test'

test-sdk:
	$(RUN) 'node --test "sdk/test/**/*.test.js"'

# The flows in Chromium against the backend. Hermetic: Chromium and Playwright come with the check, not the shell.
test-browser:
	$(NIX) build --no-link .#checks.$(SYSTEM).browser

# rustfmt and clippy, with the toolchain of the flake's nixpkgs. Not a flake check: consumers rerun those with their
# own nixpkgs, whose newer lints would fail them on code they don't own.
lint:
	$(RUN) 'cd backend && cargo fmt --check && cargo clippy --all-targets -- -D warnings'

fmt:
	$(RUN) 'cd backend && cargo fmt'

# backend/target/debug/backend, e.g. for an app's `make run BACKEND=…` while working on both.
build:
	$(RUN) 'cd backend && cargo build'

clean:
	$(RUN) 'cd backend && cargo clean'
