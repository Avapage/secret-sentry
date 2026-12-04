"""Pattern based secret scanning. Reports file and line only, with the
matched value redacted, so the report itself never leaks the secret."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass

PATTERNS = [
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("generic credential assignment",
     re.compile(r"(?i)\b(?:api[_-]?key|secret|passwd|password|access[_-]?token)\b\s*[:=]\s*[\"'][^\"'\s]{12,}[\"']")),
]
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist"}
MAX_BYTES = 1_000_000


@dataclass
class Finding:
    file: str
    line: int
    kind: str
    preview: str


def redact(value: str) -> str:
    return value[:4] + "..." if len(value) > 4 else "****"


def scan_file(path: str) -> list[Finding]:
    findings = []
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return findings
        with open(path, encoding="utf-8", errors="ignore") as fh:
            for i, line in enumerate(fh, 1):
                for kind, rx in PATTERNS:
                    m = rx.search(line)
                    if m:
                        findings.append(Finding(path, i, kind, redact(m.group(0))))
    except OSError:
        pass
    return findings


def scan_tree(root: str) -> list[Finding]:
    findings = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for f in filenames:
            findings.extend(scan_file(os.path.join(dirpath, f)))
    return findings
