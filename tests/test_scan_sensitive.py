"""The publish gate guards the repository, so it gets tests of its own."""

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
ALLOWLIST = REPO / "scripts" / "sensitive-allowlist.txt"

_spec = importlib.util.spec_from_file_location(
    "scan_sensitive", REPO / "scripts" / "scan_sensitive.py"
)
scan = importlib.util.module_from_spec(_spec)
# @dataclass resolves cls.__module__ through sys.modules, so register first.
sys.modules["scan_sensitive"] = scan
_spec.loader.exec_module(scan)


def matches(text, path="config.env"):
    """Rule ids the scanner reports for a blob of text."""
    found = scan.scan_text(text.encode(), path, "tree")
    return {f.rule for f in found}


def values(text, rule, path="config.env"):
    return {f.value for f in scan.scan_text(text.encode(), path, "tree") if f.rule == rule}


# --- credentials ----------------------------------------------------------


@pytest.mark.parametrize(
    "text, rule",
    [
        ("TS_AUTHKEY=tskey-auth-kAbCdEf1CNTRL-9xQwErTyUiOp", "secret-tailscale-key"),
        ("ADMIN_PASSWORD=n0tARealPassw0rd", "secret-assignment"),
        ('OIDC_CLIENT_SECRET="aVeryRealLookingSecret1234"', "secret-assignment"),
        ("SECRET_KEY=Zm9vYmFyYmF6cXV4MTIzNDU2", "secret-assignment"),
        ("-----BEGIN OPENSSH PRIVATE KEY-----", "secret-private-key"),
        ("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE", "secret-aws-key"),
        ("api_key: 'AbCdEf0123456789AbCdEf'", "secret-generic-token"),
        ("token=ghp_0123456789abcdefghijklmnopqrstuvwxyz", "secret-github-token"),
    ],
)
def test_credentials_are_found(text, rule):
    assert rule in matches(text)


@pytest.mark.parametrize(
    "text",
    [
        "TS_AUTHKEY=",                                   # .env.example
        "ADMIN_PASSWORD=",
        'TS_AUTHKEY: ${TS_AUTHKEY:?set TS_AUTHKEY in .env}',  # docker-compose.yml
        'TS_AUTHKEY: ""',                                # docker-compose.yml
        "oauth-secret: ${{ secrets.TS_OAUTH_SECRET }}",  # a workflow
        "SECRET_KEY=$SECRET_KEY",
        "OIDC_CLIENT_SECRET=<your-client-secret>",
        "ADMIN_PASSWORD=changeme",
    ],
)
def test_placeholders_are_not_credentials(text):
    assert not {r for r in matches(text) if r.startswith("secret-")}


def test_a_secret_name_without_a_value_is_quiet():
    assert "secret-assignment" not in matches("TS_OAUTH_CLIENT_ID=\nTS_OAUTH_CLIENT_SECRET=\n")


# --- personally identifying information -----------------------------------


def test_real_looking_email_is_flagged_and_example_domains_are_not():
    text = "ops@acmecorp.io alice@example.com bob@example.org\n"
    assert values(text, "pii-email") == {"ops@acmecorp.io"}


@pytest.mark.parametrize(
    "text, expected",
    [
        (r"C:\Users\someone\dev", r"C:\Users\someone"),
        ("/home/someone/app", "/home/someone"),
        ("/Users/someone/app", "/Users/someone"),
    ],
)
def test_home_directories_are_flagged(text, expected):
    assert expected in values(text, "pii-home-path")


def test_git_identities_are_reported_for_this_repository():
    found = scan.scan_history("HEAD")
    identities = {f.value for f in found if f.rule == "pii-git-identity"}
    assert identities, "every commit carries an author; none was reported"


# --- hosts and addresses ---------------------------------------------------


def test_documentation_addresses_are_ignored():
    text = "127.0.0.1 0.0.0.0 203.0.113.7 192.0.2.4 198.51.100.9 100.100.100.100"
    assert not {r for r in matches(text) if r.startswith("host-")}


def test_real_addresses_are_classified():
    assert values("100.88.4.17", "host-tailscale-ip") == {"100.88.4.17"}
    assert values("10.1.2.3", "host-private-ip") == {"10.1.2.3"}
    assert values("9.9.9.9", "host-public-ip") == {"9.9.9.9"}
    # A Tailscale or private address is reported once, by the specific rule.
    assert "host-public-ip" not in matches("100.88.4.17 10.1.2.3")


def test_version_pins_are_not_addresses():
    assert not matches("fastapi>=0.162.5\nuvicorn[standard]>=0.54.0\n", "requirements.txt")


def test_tailnet_names_and_node_ids():
    assert values("wazuh.acmecorp.ts.net", "host-tailnet-name") == {"wazuh.acmecorp.ts.net"}
    assert values("nAbCdEf123CNTRL", "host-tailscale-node-id") == {"nAbCdEf123CNTRL"}
    # The README's placeholder is not a name at all.
    assert not matches("https://tailwatch.<your-tailnet>.ts.net")


# --- file rules ------------------------------------------------------------


@pytest.mark.parametrize(
    "path, rule",
    [
        (".env", "file-env"),
        ("deploy/.env.production", "file-env"),
        ("certs/server.key", "file-key"),
        ("id_rsa", "file-key"),
        ("data/tsaudit.db", "file-state"),
        ("recordings/nABC/session.cast", "file-recording"),
    ],
)
def test_forbidden_paths(path, rule):
    assert rule in {f.rule for f in scan.scan_path(path, "tree")}


@pytest.mark.parametrize(
    "path",
    [".env.example", ".env.sample", "sample-recordings/nSAMPLEdst11CNTRL/sample.cast"],
)
def test_allowed_paths(path):
    assert scan.scan_path(path, "tree") == []


# --- allowlist -------------------------------------------------------------


def test_allowlist_matches_on_rule_path_and_value(tmp_path):
    f = tmp_path / "allow.txt"
    f.write_text(
        "# comment\n"
        "host-tailnet-name :: docs/* :: ([a-z]+\\.)?example\\.ts\\.net :: placeholder\n",
        encoding="utf-8",
    )
    (entry,) = scan.load_allowlist(f)
    assert entry.matches("host-tailnet-name", "docs/a.md", "wazuh.example.ts.net")
    assert not entry.matches("host-tailnet-name", "docs/a.md", "wazuh.acmecorp.ts.net")
    assert not entry.matches("host-tailnet-name", "app/main.py", "wazuh.example.ts.net")
    assert not entry.matches("pii-email", "docs/a.md", "wazuh.example.ts.net")


def test_allowlist_value_regex_may_contain_alternation(tmp_path):
    f = tmp_path / "allow.txt"
    f.write_text("pii-email :: * :: (a@b\\.io|c@d\\.io) :: fixtures\n", encoding="utf-8")
    (entry,) = scan.load_allowlist(f)
    assert entry.matches("pii-email", "anywhere.py", "a@b.io")
    assert entry.matches("pii-email", "anywhere.py", "c@d.io")
    assert not entry.matches("pii-email", "anywhere.py", "e@f.io")


def test_the_repository_allowlist_parses():
    entries = scan.load_allowlist(ALLOWLIST)
    assert entries
    assert all(e.rule == "*" or any(r.id == e.rule for r in scan.RULES)
               or e.rule in {r[0] for r in scan.PATH_RULES}
               or e.rule == "pii-git-identity"
               for e in entries), "an entry names a rule that does not exist"


# --- end to end ------------------------------------------------------------


def test_this_repository_has_no_sensitive_files():
    """The files of HEAD must stay publishable."""
    done = subprocess.run(
        [sys.executable, "scripts/scan_sensitive.py", "--mode", "tree", "--no-worktree"],
        cwd=REPO, capture_output=True, text=True,
    )
    assert done.returncode == 0, done.stdout + done.stderr


def test_allowlist_values_are_inert_but_the_rest_of_the_file_is_not():
    """Scanning the allowlist must not report the patterns it holds."""
    entry = "pii-home-path :: tests/x.py :: /home/someone :: fixture\n"
    assert not matches(entry, scan.ALLOWLIST_REL)
    # A credential outside a value field is still caught.
    assert "secret-assignment" in matches(
        entry + "# ADMIN_PASSWORD=n0tARealPassw0rd\n", scan.ALLOWLIST_REL
    )
