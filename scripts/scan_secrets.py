import argparse
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWED_FIXTURE_FILES = frozenset(
    {
        "probe/certs/probe.key",
        "probe/certs/probe.pem",
        "probe/certs/wrong.key",
        "probe/certs/wrong.pem",
    }
)
ALLOWED_ENV_VALUES = frozenset(
    {
        "netpassport_local",
        "netpassport-local-development",
    }
)
FORBIDDEN_NAMES = re.compile(r"^\.env(?:\..+)?$")
FORBIDDEN_SUFFIXES = frozenset({".p12", ".pfx", ".jks", ".keystore", ".kdbx"})
KEY_SUFFIXES = frozenset({".key", ".pem"})
EXACT_SECRET_NAMES = frozenset({"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"})
IGNORE_CHECKS = (".env", ".env.app", ".env.probe", "tls.key", "tls.pem")

PRIVATE_KEY_HEADER = "-----BEGIN " + "(?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
CONTENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private key block", re.compile(PRIVATE_KEY_HEADER)),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{36,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("Stripe live key", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
)
SECRET_ASSIGNMENT = re.compile(
    r"(?m)^[ \t]*(?:export[ \t]+)?"
    r"(NETPASSPORT_(?:POSTGRES_PASSWORD|REDIS_PASSWORD|RATE_SECRET|NETWORK_SALT)"
    r"|POSTGRES_PASSWORD|REDISCLI_AUTH)"
    r"[ \t]*[:=][ \t]*['\"]?([^\s'\"#$<>{}]{8,})['\"]?"
)
DB_URI_SECRET = re.compile(
    r"postgresql(?:\+psycopg)?://[^:\s/]+:([^@\s${}<>\"']+)@"
)
REDIS_URI_SECRET = re.compile("redis:" + r"//:([^@\s${}<>\"']+)@")


@dataclass(frozen=True)
class Finding:
    path: str
    reason: str


def git_files(root: Path) -> list[Path]:
    output = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=root,
        timeout=15,
    )
    return [
        root / raw.decode("utf-8")
        for raw in output.split(b"\0")
        if raw
    ]


def verify_gitignore(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for sample in IGNORE_CHECKS:
        result = subprocess.run(
            ["git", "check-ignore", "-q", sample],
            cwd=root,
            capture_output=True,
            timeout=5,
            check=False,
        )
        if result.returncode != 0:
            findings.append(
                Finding(sample, "secret file pattern is not ignored by .gitignore")
            )
    return findings


def scan_file(rel: str, data: bytes) -> list[Finding]:
    findings: list[Finding] = []
    name = Path(rel).name
    suffix = Path(rel).suffix.lower()
    if FORBIDDEN_NAMES.fullmatch(name) and name != ".env.example":
        findings.append(Finding(rel, "unignored environment file"))
    elif name in EXACT_SECRET_NAMES or suffix in FORBIDDEN_SUFFIXES:
        findings.append(Finding(rel, "secret or credential file"))
    elif suffix in KEY_SUFFIXES and rel not in ALLOWED_FIXTURE_FILES:
        findings.append(Finding(rel, "unexpected key or certificate file"))

    if rel in ALLOWED_FIXTURE_FILES or b"\0" in data:
        return findings
    text = data.decode("utf-8", errors="replace")
    for label, pattern in CONTENT_PATTERNS:
        if pattern.search(text):
            findings.append(Finding(rel, f"contains {label}"))
    for match in SECRET_ASSIGNMENT.finditer(text):
        value = match.group(2)
        if value not in ALLOWED_ENV_VALUES:
            findings.append(Finding(rel, f"hardcoded secret in {match.group(1)}"))
    for match in DB_URI_SECRET.finditer(text):
        if match.group(1) not in ALLOWED_ENV_VALUES:
            findings.append(Finding(rel, "hardcoded Postgres password in URI"))
    if REDIS_URI_SECRET.search(text):
        findings.append(Finding(rel, "hardcoded Redis password in URI"))
    return findings


def scan_repo(root: Path, *, check_git_ignore: bool = True) -> list[Finding]:
    findings = verify_gitignore(root) if check_git_ignore else []
    for path in git_files(root):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        findings.extend(scan_file(rel, path.read_bytes()))
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify secret files are gitignored and scan tracked files."
    )
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    root = args.root.resolve()
    findings = scan_repo(root)
    if findings:
        for finding in findings:
            print(f"FAIL  {finding.path}: {finding.reason}")
        return 1
    print("Secret scan passed: .env and secret files ignored, no leaks found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
