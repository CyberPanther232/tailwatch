#!/bin/sh
# Point this clone's hooks at .githooks, so the sensitive-data scan runs on
# every push. Run once per clone:
#
#   sh scripts/install-hooks.sh
#
# To undo:  git config --unset core.hooksPath
set -eu
cd "$(git rev-parse --show-toplevel)"
git config core.hooksPath .githooks
chmod +x .githooks/* 2>/dev/null || true
echo "core.hooksPath = .githooks"
echo "Pushes from this clone are now scanned by .githooks/pre-push."
echo "Only 'git push --no-verify' skips it."
