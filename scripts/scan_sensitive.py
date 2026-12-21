#!/usr/bin/env python3
"""Scan this repository for data that must not be published.

Checks both the files that would ship and the commit history that would ship,
because a secret removed from the tree is still reachable in an old commit.

    python scripts/scan_sensitive.py              # tree + history of HEAD
    python scripts/scan_sensitive.py --mode tree  # only the files
    python scripts/scan_sensitive.py --ref publish --format json

Exit status is 2 when anything of severity "block" or "review" is found, 0
otherwise.  Intentional placeholders are silenced in scripts/sensitive-allowlist.txt;
see the header of that file for the format.  Nothing is ever rewritten here -
findings are reported for a human to act on.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_ALLOWLIST = REPO / "scripts" / "sensitive-allowlist.txt"
META_PATH = "(commit metadata)"

# Repo-relative path of the allowlist in use. Its value column holds patterns
# for values that have already been reviewed, so scanning it verbatim reports
# every entry as a finding. The value column is blanked before that file is
# scanned; everything else in it - comments, reasons, stray text - is scanned
# normally, so a credential pasted anywhere but a value field is still caught.
ALLOWLIST_REL = "scripts/sensitive-allowlist.txt"

# Severities.  "block" is a hard stop, "review" needs a human decision, "note"
# is informational and never fails the scan.
BLOCK, REVIEW, NOTE = "block", "review", "note"
FAILING = (BLOCK, REVIEW)


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------

# Environment variables that hold a credential in this project.
SECRET_NAMES = (
    "TS_AUTHKEY|TS_OAUTH_CLIENT_SECRET|TS_OAUTH_SECRET|TS_OAUTH_CLIENT_ID"
    "|TS_API_KEY|SECRET_KEY|OIDC_CLIENT_SECRET|OIDC_CLIENT_ID|ADMIN_PASSWORD"
    "|WAZUH_AGENT_KEY|DEPLOY_KEY|GH_TOKEN|GITHUB_TOKEN"
)

# A value that is obviously not a real credential.  Checked against the whole
# value, after stripping quotes.
PLACEHOLDER = re.compile(
    r"""^(?:
          |\.\.\.|-+|x{3,}|X{3,}|\*{3,}
        | \$[{(].*                      # ${VAR:?msg}, ${{ secrets.X }}
        | \$[A-Za-z_][A-Za-z0-9_]*      # $TS_AUTHKEY
        | <[^>]*>                       # <your-tailnet>
        | (?:changeme|change-me|replace[-_]?me|todo|tbd|none|unset|empty)
        | (?:your|my|the)[-_][A-Za-z0-9_-]*
        | (?:test|fake|dummy|sample|example|placeholder)[-_.][A-Za-z0-9_.-]*
        | [A-Za-z0-9_-]*(?:placeholder|example|redacted)[A-Za-z0-9_-]*
        )$""",
    re.VERBOSE | re.IGNORECASE,
)

# IPv4 ranges that are documentation or universally public, never a clue about
# one particular deployment.  Anything else is reported.
DOC_IP_PREFIXES = (
    "0.",
    "127.",
    "192.0.2.",        # TEST-NET-1
    "198.51.100.",     # TEST-NET-2
    "203.0.113.",      # TEST-NET-3
    "255.255.255.255",
    "100.100.100.100",  # Tailscale MagicDNS, identical on every tailnet
)

# Email domains that cannot belong to a real person.
DOC_EMAIL_DOMAINS = (
    "example.com",
    "example.org",
    "example.net",
    "example.edu",
    "localhost",
    "localdomain",
    "test",
    "invalid",
)


@dataclass
class Rule:
    id: str
    severity: str
    pattern: re.Pattern
    why: str
    # Called with the regex match; return True to keep the finding.
    keep: object = None
    # Restrict to these path globs (None = every file).
    paths: object = None


def _ip_is_interesting(m: re.Match) -> bool:
    ip = m.group(0)
    return not any(ip == p or ip.startswith(p) for p in DOC_IP_PREFIXES)


def _email_is_interesting(m: re.Match) -> bool:
    domain = m.group(0).rsplit("@", 1)[1].lower()
    return not any(domain == d or domain.endswith("." + d) for d in DOC_EMAIL_DOMAINS)


def _assigned_value_is_real(m: re.Match) -> bool:
    value = (m.group("value") or "").strip().strip("\"'").strip()
    return not PLACEHOLDER.match(value)


IPV4 = r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])"
CGNAT = re.compile(r"^100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.")
PRIVATE = re.compile(
    r"^(?:10\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)"
)


def _is_plain_public_ip(m: re.Match) -> bool:
    """Public literals only; the Tailscale and RFC1918 rules cover the rest."""
    ip = m.group(0)
    return (
        _ip_is_interesting(m)
        and not CGNAT.match(ip)
        and not PRIVATE.match(ip)
        and not ip.startswith(("224.", "239.", "240."))
    )

RULES: list[Rule] = [
    # ---- secrets and credentials -----------------------------------------
    Rule(
        "secret-tailscale-key",
        BLOCK,
        re.compile(r"\btskey-[A-Za-z0-9]{3,}-[A-Za-z0-9]{6,}"),
        "Tailscale auth key or OAuth client secret",
    ),
    Rule(
        "secret-assignment",
        BLOCK,
        re.compile(
            rf"\b(?P<name>{SECRET_NAMES})\b[ \t]*[:=][ \t]*"r"(?P<value>\$\{\{[^}]*\}\}|\$\{[^}]*\}|\"[^\"\n]*\"|'[^'\n]*'|[^\s#,}]*)"
        ),
        "credential variable assigned a non-placeholder value",
        keep=_assigned_value_is_real,
    ),
    Rule(
        "secret-private-key",
        BLOCK,
        re.compile(r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----"),
        "private key block",
    ),
    Rule(
        "secret-generic-token",
        BLOCK,
        re.compile(
            r"(?i)\b(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|refresh[_-]?token"
            r"|client[_-]?secret|bearer|passwd|password)\b"
            r"[ \t]*[:=][ \t]*(?P<value>\$\{[^}]*\}|\"[^\"\n]{8,}\"|'[^'\n]{8,}'|[A-Za-z0-9+/=_-]{16,})"
        ),
        "generic credential assigned a non-placeholder value",
        keep=_assigned_value_is_real,
    ),
    Rule(
        "secret-aws-key",
        BLOCK,
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "AWS access key id",
    ),
    Rule(
        "secret-jwt",
        BLOCK,
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+"),
        "JSON web token",
    ),
    Rule(
        "secret-github-token",
        BLOCK,
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
        "GitHub token",
    ),
    # ---- personally identifying information -------------------------------
    Rule(
        "pii-email",
        REVIEW,
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "email address",
        keep=_email_is_interesting,
    ),
    Rule(
        "pii-home-path",
        BLOCK,
        re.compile(
            r"(?:[Cc]:\\+[Uu]sers\\+[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+)"
        ),
        "path containing a local account name",
    ),
    # ---- host-specific and deployment-specific values ---------------------
    Rule(
        "host-windows-path",
        REVIEW,
        re.compile(r"(?<![\w:])[A-Za-z]:\\\\?[A-Za-z0-9._\\-]{3,}"),
        "absolute Windows path",
    ),
    Rule(
        "host-tailnet-name",
        REVIEW,
        re.compile(r"\b[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9-]+)*\.ts\.net\b"),
        "Tailscale tailnet or node name",
    ),
    Rule(
        "host-tailscale-ip",
        REVIEW,
        re.compile(r"(?<![\w.])100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}(?![\w.])"),
        "Tailscale address (100.64/10)",
        keep=_ip_is_interesting,
    ),
    Rule(
        "host-private-ip",
        REVIEW,
        re.compile(
            r"(?<![\w.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
            r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
            r"|192\.168\.\d{1,3}\.\d{1,3}"
            r"|169\.254\.\d{1,3}\.\d{1,3})(?![\w.])"
        ),
        "private network address",
    ),
    Rule(
        "host-public-ip",
        REVIEW,
        re.compile(IPV4),
        "public IP address literal",
        keep=_is_plain_public_ip,
    ),
    Rule(
        "host-deploy-path",
        REVIEW,
        re.compile(r"/opt/[A-Za-z0-9._-]*[A-Za-z0-9_-]"),
        "absolute deployment path",
    ),
    Rule(
        "host-tailscale-node-id",
        REVIEW,
        re.compile(r"\bn[A-Za-z0-9]{6,}(?:CNTRL|cntrl)\b"),
        "Tailscale node id",
    ),
]

# Paths that must never ship, matched against the repo-relative path.
PATH_RULES: list[tuple[str, str, str, tuple[str, ...], tuple[str, ...]]] = [
    (
        "file-env",
        BLOCK,
        "environment file; only .env.example may ship",
        (".env", ".env.*", "**/.env", "**/.env.*"),
        (".env.example", ".env.sample", ".env.template", ".env.dist",
         "**/.env.example", "**/.env.sample", "**/.env.template", "**/.env.dist"),
    ),
    (
        "file-key",
        BLOCK,
        "key or certificate file",
        ("*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*_rsa", "*_dsa",
         "*_ecdsa", "*_ed25519", "id_rsa*", "**/*.pem", "**/*.key"),
        (),
    ),
    (
        "file-state",
        BLOCK,
        "database or state file; may hold real session data",
        ("*.db", "*.sqlite", "*.sqlite3", "**/*.db", "**/*.sqlite", "**/*.sqlite3"),
        (),
    ),
    (
        "file-recording",
        REVIEW,
        "session recording outside sample-recordings/; holds real commands",
        ("*.cast", "**/*.cast"),
        ("sample-recordings/**",),
    ),
]


# --------------------------------------------------------------------------
# Allowlist
# --------------------------------------------------------------------------


@dataclass
class AllowEntry:
    rule: str
    path: str
    value: re.Pattern | None
    reason: str
    line_no: int
    used: int = 0

    def matches(self, rule_id: str, path: str, value: str) -> bool:
        if self.rule != "*" and self.rule != rule_id:
            return False
        if self.path != "*" and not (
            fnmatch.fnmatch(path, self.path)
            or fnmatch.fnmatch(path, self.path.rstrip("/") + "/*")
        ):
            return False
        if self.value is not None and not self.value.fullmatch(value):
            return False
        return True


def load_allowlist(path: Path) -> list[AllowEntry]:
    entries: list[AllowEntry] = []
    if not path.exists():
        return entries
    for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = [p.strip() for p in line.split("::")]
        if len(parts) < 2:
            sys.stderr.write(f"{path}:{n}: need at least 'rule :: path'\n")
            continue
        rule, pat = parts[0] or "*", parts[1] or "*"
        value_src = parts[2] if len(parts) > 2 and parts[2] else None
        reason = parts[3] if len(parts) > 3 else ""
        try:
            value = re.compile(value_src) if value_src else None
        except re.error as exc:
            sys.stderr.write(f"{path}:{n}: bad regex: {exc}\n")
            continue
        entries.append(AllowEntry(rule, pat, value, reason, n))
    return entries


# --------------------------------------------------------------------------
# Finding collection
# --------------------------------------------------------------------------


@dataclass
class Finding:
    rule: str
    severity: str
    why: str
    scope: str  # "tree", "history" or "worktree"
    path: str
    line: int
    value: str
    commits: list = field(default_factory=list)

    def key(self):
        return (self.rule, self.scope, self.path, self.line, self.value)


def _is_binary(data: bytes) -> bool:
    return b"\x00" in data[:8000]


def _blank_allowlist_values(text: str) -> str:
    """Replace each entry's value regex with spaces, keeping line/column count."""
    out = []
    for line in text.split("\n"):
        body, sep, comment = line.partition("#")
        parts = body.split("::")
        if len(parts) >= 3:
            parts[2] = " " * len(parts[2])
            body = "::".join(parts)
        out.append(body + sep + comment)
    return "\n".join(out)


def scan_text(data: bytes, path: str, scope: str) -> list[Finding]:
    if _is_binary(data):
        return []
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("latin-1")
    if path == ALLOWLIST_REL:
        text = _blank_allowlist_values(text)
    out: list[Finding] = []
    for rule in RULES:
        if rule.paths and not any(fnmatch.fnmatch(path, g) for g in rule.paths):
            continue
        for m in rule.pattern.finditer(text):
            if rule.keep and not rule.keep(m):
                continue
            line = text.count("\n", 0, m.start()) + 1
            out.append(
                Finding(rule.id, rule.severity, rule.why, scope, path, line, m.group(0))
            )
    return out


def scan_path(path: str, scope: str) -> list[Finding]:
    name = os.path.basename(path)
    out: list[Finding] = []
    for rule_id, severity, why, globs, exceptions in PATH_RULES:
        if any(fnmatch.fnmatch(path, g) or fnmatch.fnmatch(name, g) for g in exceptions):
            continue
        if any(fnmatch.fnmatch(path, g) or fnmatch.fnmatch(name, g) for g in globs):
            out.append(Finding(rule_id, severity, why, scope, path, 0, path))
    return out


# --------------------------------------------------------------------------
# Git plumbing
# --------------------------------------------------------------------------


def git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=REPO, check=True, capture_output=True, text=True,
        encoding="utf-8", errors="replace",
    ).stdout


def tracked_files(ref: str) -> list[str]:
    return [p for p in git("ls-tree", "-r", "--name-only", ref).splitlines() if p]


def blob_contents(shas: list[str]) -> dict[str, bytes]:
    """Read many blobs in one git invocation."""
    if not shas:
        return {}
    proc = subprocess.Popen(
        ["git", "cat-file", "--batch"], cwd=REPO,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    )
    out, _ = proc.communicate(("\n".join(shas) + "\n").encode())
    result: dict[str, bytes] = {}
    pos = 0
    while pos < len(out):
        nl = out.find(b"\n", pos)
        if nl < 0:
            break
        header = out[pos:nl].decode("utf-8", "replace").split()
        pos = nl + 1
        if len(header) < 3:
            continue
        sha, size = header[0], int(header[2])
        result[sha] = out[pos : pos + size]
        pos += size + 1
    return result


def scan_tree(ref: str) -> list[Finding]:
    findings: list[Finding] = []
    entries = []
    for line in git("ls-tree", "-r", ref).splitlines():
        meta, _, path = line.partition("\t")
        bits = meta.split()
        if len(bits) >= 3 and bits[1] == "blob":
            entries.append((bits[2], path))
    blobs = blob_contents(sorted({sha for sha, _ in entries}))
    for sha, path in entries:
        findings += scan_path(path, "tree")
        findings += scan_text(blobs.get(sha, b""), path, "tree")
    return findings


def scan_history(ref: str) -> list[Finding]:
    commits = [c for c in git("rev-list", ref).splitlines() if c]
    # blob sha -> (path, [commits it appeared in])
    blob_paths: dict[tuple[str, str], list[str]] = {}
    for commit in commits:
        for line in git("ls-tree", "-r", commit).splitlines():
            meta, _, path = line.partition("\t")
            bits = meta.split()
            if len(bits) >= 3 and bits[1] == "blob":
                blob_paths.setdefault((bits[2], path), []).append(commit[:10])

    blobs = blob_contents(sorted({sha for sha, _ in blob_paths}))
    findings: list[Finding] = []
    seen: dict[tuple, Finding] = {}
    for (sha, path), where in blob_paths.items():
        for f in scan_path(path, "history") + scan_text(blobs.get(sha, b""), path, "history"):
            # The same string drifts across line numbers as a file is edited;
            # collapse those into one finding, keyed on the value alone.
            f.line = 0
            prior = seen.get(f.key())
            if prior:
                prior.commits = sorted(set(prior.commits) | set(where))
            else:
                f.commits = sorted(set(where))
                seen[f.key()] = f
                findings.append(f)

    # Commit metadata: identities and messages travel with the history.
    identities: dict[str, list[str]] = {}
    for line in git(
        "log", "--format=%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%s", ref
    ).splitlines():
        if not line:
            continue
        parts = line.split("\x1f")
        if len(parts) < 6:
            continue
        sha, an, ae, cn, ce, subject = parts[:6]
        for who in {f"{an} <{ae}>", f"{cn} <{ce}>"}:
            identities.setdefault(who, []).append(sha[:10])
        findings += scan_text(subject.encode("utf-8"), META_PATH, "commits")
    for who, where in sorted(identities.items()):
        findings.append(
            Finding(
                "pii-git-identity", REVIEW,
                "author/committer identity carried by every commit",
                "commits", META_PATH, 0, who, sorted(set(where)),
            )
        )
    return findings


def scan_worktree() -> list[Finding]:
    """Untracked files that would not ship but are worth knowing about."""
    out: list[Finding] = []
    ignored = git("status", "--porcelain", "--ignored=matching", "-unormal").splitlines()
    for line in ignored:
        if len(line) < 4:
            continue
        path = line[3:].strip().strip('"')
        for f in scan_path(path.rstrip("/"), "worktree"):
            f.severity = NOTE
            f.why = f.why + " (untracked, will not ship)"
            out.append(f)
    return out


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------


def merge(findings: list[Finding]) -> list[Finding]:
    """Fold the history view into the tree view.

    A value still present in the files becomes one "tree+history" finding; a
    value that survives only in old commits is reported on its own, because
    deleting it from the tree did not unpublish it.
    """
    tree = [f for f in findings if f.scope == "tree"]
    other = [f for f in findings if f.scope != "tree"]
    by_value: dict[tuple, list[Finding]] = {}
    for f in tree:
        by_value.setdefault((f.rule, f.path, f.value), []).append(f)

    out = list(tree)
    for f in other:
        twins = by_value.get((f.rule, f.path, f.value)) if f.scope == "history" else None
        if twins:
            for t in twins:
                t.scope = "tree+history"
                t.commits = sorted(set(t.commits) | set(f.commits))
        else:
            if f.scope == "history":
                f.scope = "history only"
                f.why += " - no longer in the files, still in old commits"
            out.append(f)

    deduped: dict[tuple, Finding] = {}
    for f in out:
        k = (f.rule, f.scope, f.path, f.line, f.value)
        if k in deduped:
            deduped[k].commits = sorted(set(deduped[k].commits) | set(f.commits))
        else:
            deduped[k] = f
    return list(deduped.values())


def apply_allowlist(findings, allow):
    kept, suppressed = [], []
    for f in findings:
        for entry in allow:
            if entry.matches(f.rule, f.path, f.value):
                entry.used += 1
                suppressed.append(f)
                break
        else:
            kept.append(f)
    return kept, suppressed


SEV_ORDER = {BLOCK: 0, REVIEW: 1, NOTE: 2}


def report_text(kept, suppressed, allow, modes, ref, failing=FAILING) -> str:
    lines = [
        f"Sensitive-data scan of {ref} ({', '.join(modes)})",
        "=" * 72,
    ]
    by_sev: dict[str, list[Finding]] = {}
    for f in kept:
        by_sev.setdefault(f.severity, []).append(f)

    for sev in sorted(by_sev, key=lambda s: SEV_ORDER.get(s, 9)):
        group = sorted(by_sev[sev], key=lambda f: (f.rule, f.path, f.line))
        label = {BLOCK: "BLOCKING", REVIEW: "NEEDS REVIEW", NOTE: "NOTE"}[sev]
        lines.append("")
        lines.append(f"{label} ({len(group)})")
        lines.append("-" * 72)
        for f in group:
            where = f.path if f.line == 0 else f"{f.path}:{f.line}"
            lines.append(f"  [{f.rule}] {f.scope}: {where}")
            lines.append(f"      {f.why}")
            lines.append(f"      match: {f.value[:160]}")
            if f.commits:
                shown = ", ".join(f.commits[:6])
                more = f" (+{len(f.commits) - 6} more)" if len(f.commits) > 6 else ""
                lines.append(f"      commits: {shown}{more}")

    lines.append("")
    lines.append("-" * 72)
    lines.append(f"suppressed by allowlist: {len(suppressed)}")
    fired = {f.rule for f in kept} | {f.rule for f in suppressed}
    unused = [e for e in allow if not e.used and (e.rule == "*" or e.rule in fired)]
    if unused:
        lines.append(
            "allowlist entries that matched nothing (stale?): "
            + ", ".join(f"line {e.line_no}" for e in unused)
        )
    count = sum(1 for f in kept if f.severity in failing)
    lines.append(
        f"RESULT: {count} finding(s) must be resolved before publishing."
        if count
        else "RESULT: clean - nothing blocking publication."
    )
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--ref", default="HEAD", help="ref to scan (default HEAD)")
    ap.add_argument(
        "--mode", default="both", choices=["tree", "history", "both"],
        help="scan the files of --ref, its whole history, or both",
    )
    ap.add_argument("--allowlist", type=Path, default=DEFAULT_ALLOWLIST)
    ap.add_argument("--format", default="text", choices=["text", "json"])
    ap.add_argument(
        "--fail-on", default="review", choices=["block", "review"],
        help="lowest severity that makes this exit non-zero (default review, "
             "i.e. both block and review)",
    )
    ap.add_argument(
        "--allow-identity", action="append", default=[], metavar='"Name <email>"',
        help="accept this author/committer identity in the published history; "
             "given on the command line so it need not be written into the "
             "allowlist file (repeatable)",
    )
    ap.add_argument(
        "--no-worktree", action="store_true",
        help="skip the informational check for untracked secret files",
    )
    args = ap.parse_args()

    failing = (BLOCK,) if args.fail_on == "block" else FAILING
    global ALLOWLIST_REL
    try:
        ALLOWLIST_REL = args.allowlist.resolve().relative_to(REPO).as_posix()
    except ValueError:
        ALLOWLIST_REL = args.allowlist.name

    allow = load_allowlist(args.allowlist)
    for who in args.allow_identity:
        allow.append(AllowEntry(
            "pii-git-identity", META_PATH, re.compile(re.escape(who)),
            "accepted with --allow-identity", 0,
        ))
    modes = ["tree", "history"] if args.mode == "both" else [args.mode]

    findings: list[Finding] = []
    if "tree" in modes:
        findings += scan_tree(args.ref)
    if "history" in modes:
        findings += scan_history(args.ref)
    if not args.no_worktree:
        try:
            findings += scan_worktree()
        except subprocess.CalledProcessError:
            pass

    kept, suppressed = apply_allowlist(merge(findings), allow)

    if args.format == "json":
        print(json.dumps(
            {
                "ref": args.ref,
                "modes": modes,
                "findings": [vars(f) for f in kept],
                "suppressed": len(suppressed),
            },
            indent=2,
        ))
    else:
        print(report_text(kept, suppressed, allow, modes, args.ref, failing))

    return 2 if any(f.severity in failing for f in kept) else 0


if __name__ == "__main__":
    sys.exit(main())
