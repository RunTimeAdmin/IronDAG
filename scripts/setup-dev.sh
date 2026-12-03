#!/usr/bin/env bash
# Enable the repository's git hooks from .githooks/. Run once after cloning.
# The pre-commit hook blocks commits that add IP addresses to Markdown files.
set -euo pipefail

repo_root="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
cd "$repo_root"

git config core.hooksPath .githooks
chmod +x .githooks/*

echo "Git hooks enabled from .githooks/ (pre-commit checks staged .md files for IP addresses)."
