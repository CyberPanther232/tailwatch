#!/bin/sh
# Publish Tailwatch from this private repository to a public one.
#
#   scripts/publish-public.sh                       # build + scan, push nothing
#   scripts/publish-public.sh --repo me/tailwatch --push
#
# Nothing leaves this machine unless --push is given, and --push runs only after
# scripts/scan_sensitive.py reports the staging branch clean. The staging branch
# is built with git plumbing: your working tree, index and current branch are
# never touched.
#
# Modes
#   --mode squash   (default) one orphan commit holding the current tree. The
#                   public repository gets the code and none of the history, so
#                   no old commit, old author identity or once-committed secret
#                   is reachable from it.
#   --mode history  the whole history as it stands. Every commit keeps its
#                   author name and email, and anything ever committed stays
#                   reachable with git log. Each human identity must then be
#                   named with --allow-identity before the scan will pass.
set -eu

MODE=squash
STAGING=public-staging
BRANCH=main
REMOTE=
REPO=
DO_PUSH=0
FORCE=
MESSAGE=
AS=
SOURCE=HEAD
ALLOW=""

usage() {
    sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
    cat <<'EOF'

Options
  --repo OWNER/NAME        public repository on github.com
  --remote URL             push URL (use instead of --repo)
  --mode squash|history    what history the public repository gets
  --branch NAME            branch to publish as (default main)
  --source REF             what to publish (default HEAD)
  --as "Name <email>"      author of the squashed commit (default: git config)
  --allow-identity "N <e>" accept this identity in the published history
  --message TEXT           commit message for the squashed commit
  --staging-branch NAME    local branch to build (default public-staging)
  --push                   push, if and only if the scan passes
  --force                  allow a non-fast-forward push (re-publishing)
  -h, --help               this text
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --repo)            REPO=$2; shift 2 ;;
        --remote)          REMOTE=$2; shift 2 ;;
        --mode)            MODE=$2; shift 2 ;;
        --branch)          BRANCH=$2; shift 2 ;;
        --source)          SOURCE=$2; shift 2 ;;
        --as)              AS=$2; shift 2 ;;
        --allow-identity)  ALLOW="$ALLOW$2
"; shift 2 ;;
        --message)         MESSAGE=$2; shift 2 ;;
        --staging-branch)  STAGING=$2; shift 2 ;;
        --push)            DO_PUSH=1; shift ;;
        --force)           FORCE=--force; shift ;;
        -h|--help)         usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 64 ;;
    esac
done

case "$MODE" in
    squash|history) ;;
    *) echo "--mode must be squash or history." >&2; exit 64 ;;
esac

cd "$(git rev-parse --show-toplevel)"

die() { echo "" >&2; echo "FAILED: $*" >&2; exit 1; }

# ---------------------------------------------------------------- interpreter
PY=
for candidate in .venv/Scripts/python.exe .venv/bin/python python3 python; do
    if [ -x "$candidate" ] || command -v "$candidate" >/dev/null 2>&1; then
        PY=$candidate
        break
    fi
done
[ -n "$PY" ] || die "no python interpreter found."

# ---------------------------------------------------------------- preflight
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    die "the working tree has uncommitted changes. Commit or stash them first,
         so that what is scanned is exactly what would be published."
fi
git rev-parse --verify --quiet "$SOURCE^{commit}" >/dev/null \
    || die "--source $SOURCE is not a commit."

if [ "$DO_PUSH" = 1 ] && [ "$(git config --get core.hooksPath || true)" != ".githooks" ]; then
    die "the pre-push guard is not installed, so a later plain 'git push' would
         not be scanned. Install it once with:

           sh scripts/install-hooks.sh"
fi

# Push by remote name where there is one: .githooks/pre-push recognises the
# public remote by name, and gives a push to it the full history scan.
PUSH_TARGET=
if [ -z "$REMOTE" ] && [ -n "$REPO" ]; then
    REMOTE="https://github.com/$REPO.git"
fi
if [ -z "$REMOTE" ]; then
    REMOTE=$(git remote get-url public 2>/dev/null || true)
    [ -n "$REMOTE" ] && PUSH_TARGET=public
fi
if [ -z "$PUSH_TARGET" ] && [ -n "$REMOTE" ]; then
    [ "$(git remote get-url public 2>/dev/null || true)" = "$REMOTE" ] && PUSH_TARGET=public
fi
[ -n "$PUSH_TARGET" ] || PUSH_TARGET=$REMOTE
[ "$DO_PUSH" = 0 ] || [ -n "$REMOTE" ] \
    || die "--push needs --repo OWNER/NAME, --remote URL, or a remote named 'public'."

ORIGIN=$(git remote get-url origin 2>/dev/null || true)
if [ -n "$REMOTE" ] && [ "$REMOTE" = "$ORIGIN" ]; then
    die "the public remote is the same as origin. Refusing to touch the private
         repository."
fi

# ---------------------------------------------------------------- build
TREE=$(git rev-parse "$SOURCE^{tree}")

if [ "$MODE" = squash ]; then
    if [ -z "$AS" ]; then
        name=$(git config user.name || true)
        mail=$(git config user.email || true)
        [ -n "$name" ] && [ -n "$mail" ] \
            || die "set git user.name and user.email, or pass --as \"Name <email>\"."
        AS="$name <$mail>"
    fi
    case "$AS" in
        *"<"*">"*) ;;
        *) die "--as must look like: \"Name <email>\"" ;;
    esac
    AS_NAME=${AS%% <*}
    AS_MAIL=${AS#*<}; AS_MAIL=${AS_MAIL%>*}

    if [ -z "$MESSAGE" ]; then
        MESSAGE="Tailwatch: Tailscale SSH session auditing for Wazuh

Initial public release. Developed in a private repository; published as a
single commit so that no earlier revision is reachable here."
    fi

    COMMIT=$(
        GIT_AUTHOR_NAME="$AS_NAME"    GIT_AUTHOR_EMAIL="$AS_MAIL" \
        GIT_COMMITTER_NAME="$AS_NAME" GIT_COMMITTER_EMAIL="$AS_MAIL" \
        git commit-tree "$TREE" -m "$MESSAGE"
    )
    ALLOW="$ALLOW$AS
"
else
    COMMIT=$(git rev-parse "$SOURCE^{commit}")
fi

git update-ref "refs/heads/$STAGING" "$COMMIT"

# ---------------------------------------------------------------- scan
# Turn the newline-separated identity list into --allow-identity arguments.
set --
OLDIFS=$IFS
IFS='
'
for who in $ALLOW; do
    [ -n "$who" ] || continue
    IFS=$OLDIFS
    set -- "$@" --allow-identity "$who"
    IFS='
'
done
IFS=$OLDIFS

echo "Scanning refs/heads/$STAGING ($MODE) before anything is pushed..."
echo
if ! "$PY" scripts/scan_sensitive.py --ref "$STAGING" --mode both --no-worktree "$@"; then
    echo ""
    echo "Nothing was pushed. Resolve the findings above, or - if a value is a" >&2
    echo "documentation placeholder - add a narrow entry to" >&2
    echo "scripts/sensitive-allowlist.txt and run this again." >&2
    if [ "$MODE" = history ]; then
        echo "" >&2
        echo "Publishing the full history means publishing every identity listed" >&2
        echo "above. --mode squash avoids that; if you really want the history," >&2
        echo "pass --allow-identity once per identity." >&2
    fi
    exit 2
fi

# ---------------------------------------------------------------- manifest
FILES=$(git ls-tree -r --name-only "$STAGING")
echo
echo "========================================================================"
echo "WOULD PUBLISH"
echo "========================================================================"
echo "  source ref      $SOURCE ($(git rev-parse --short "$SOURCE"))"
echo "  mode            $MODE"
echo "  staging branch  refs/heads/$STAGING ($(git rev-parse --short "$STAGING"))"
echo "  as branch       $BRANCH"
echo "  remote          ${REMOTE:-<none given>}"
echo "  commits         $(git rev-list --count "$STAGING")"
echo "  files           $(printf '%s\n' "$FILES" | wc -l | tr -d ' ')"
echo
echo "  author(s) of the published commits:"
git log --format='    %an <%ae>' "$STAGING" | sort -u
echo
echo "  files:"
printf '%s\n' "$FILES" | sed 's/^/    /'
echo

if [ "$DO_PUSH" = 0 ]; then
    cat <<EOF
Nothing has been pushed; --push was not given.

Review the list above. When it is right:

  1. Create the public repository (this script never creates it):
       gh repo create ${REPO:-OWNER/tailwatch} --public --description "Tailscale SSH session auditing for Wazuh"
  2. Publish:
       sh scripts/publish-public.sh --repo ${REPO:-OWNER/tailwatch} --mode $MODE --push
EOF
    exit 0
fi

if [ "$PUSH_TARGET" != public ] \
   && [ "$(git config --get tailwatch.publicRemote || true)" != "$REMOTE" ]; then
    cat <<EOF

Note: this remote is not registered, so a later plain "git push" to it would get
only the quick file scan from .githooks/pre-push, not the history scan. Register
it once with either of:

  git remote add public $REMOTE
  git config tailwatch.publicRemote $REMOTE

EOF
fi

echo "Pushing refs/heads/$STAGING -> $PUSH_TARGET ($BRANCH)"
# .githooks/pre-push repeats the scan; tell it which identities this run
# accepted, so it reaches the same verdict.
TAILWATCH_ALLOW_IDENTITY="$ALLOW" \
    git push $FORCE "$PUSH_TARGET" "refs/heads/$STAGING:refs/heads/$BRANCH"
echo
echo "Published. The public repository now holds the $(git rev-list --count "$STAGING") commit(s) listed above."
