# Enable the repository's git hooks from .githooks/. Run once after cloning.
# The pre-commit hook blocks commits that add IP addresses to Markdown files.
# Git for Windows runs the hook with its bundled bash.
$ErrorActionPreference = 'Stop'

$repoRoot = git -C $PSScriptRoot rev-parse --show-toplevel
if ($LASTEXITCODE -ne 0) { throw 'This script must stay inside the IronDAG repository.' }

git -C $repoRoot config core.hooksPath .githooks
if ($LASTEXITCODE -ne 0) { throw 'Could not set core.hooksPath.' }

Write-Host 'Git hooks enabled from .githooks/ (pre-commit checks staged .md files for IP addresses).'
