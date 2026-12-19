"""Check local text files for possible hardcoded secrets."""

import argparse
import logging
import os
from pathlib import Path
import re


# These formats use a specific prefix and length to reduce false positives.
PATTERNS = {
    "AWS access key ID": r"\b(?:AKIA|ASIA)[A-Z2-7]{16}\b",
    "Google API key": r"(?<![\w-])AIza[A-Za-z0-9_-]{35}(?![\w-])",
    "GitHub token": r"\bghp_[A-Za-z0-9]{36}\b",
    "SendGrid key": r"(?<![\w-])SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![\w-])",
    "Slack bot token": r"\bxoxb-\d{10,13}-\d{10,13}-[A-Za-z0-9]{24,34}\b",
    "Private key header": r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----",
}

# Accept both settings like db_password = "..." and JSON fields like "token": "...".
FIELDS = {
    "Password": r"password|passwd|pwd",
    "API key": r"api[_-]?key",
    "Token": r"token|accesstoken|authtoken",
}
# The first group captures the value. Ignore comparisons like password == "test".
VALUE = r"""\s*(?:=(?!=)|:)\s*("[^"]*"|'[^']*'|[\w./+@!%-][\w./+@!%=-]*(?=\s*(?:$|[,;#}])))"""


def check_line(line):
    """Find possible secrets on one line."""
    matches = []
    for label, pattern in PATTERNS.items():
        for match in re.finditer(pattern, line):
            matches.append((label, match.group()))

    for label, field in FIELDS.items():
        pattern = rf"""\b(?:\w+_)?(?:{field})\b["']?""" + VALUE
        for match in re.finditer(pattern, line, re.IGNORECASE):
            value = match.group(1).strip("'\"").strip()
            minimum = 4 if label == "Password" else 8
            if len(value) < minimum or value.lower() in ("none", "null", "true", "false"):
                continue
            if value.startswith(("$", "process.env.", "os.environ")):
                continue

            # A GitHub token assigned to "token" should only count once.
            if any(re.search(regex, value) for regex in PATTERNS.values()):
                continue
            matches.append((label, match.group()))
    return matches


def files_in(path):
    """Walk subfolders in a predictable order without following links."""
    if path.is_file():
        yield path
        return

    def warn(error):
        logging.warning("Cannot read directory: %s", error)

    for root, folders, names in os.walk(path, onerror=warn):
        folders[:] = sorted(d for d in folders if d != ".git")
        for name in sorted(names):
            file = Path(root) / name
            if not file.is_symlink() and file.is_file():
                yield file


def scan_file(file):
    """Return findings only after the file has been read successfully."""
    findings = []
    with file.open(encoding="utf-8-sig") as source:
        for number, line in enumerate(source, start=1):
            if "\x00" in line:
                raise ValueError("binary data")
            for label, match in check_line(line):
                findings.append((number, label, match))
    return findings


def main():
    parser = argparse.ArgumentParser(description="Scan local files for hardcoded secrets.")
    parser.add_argument("path", type=Path, help="text file or folder to scan recursively")
    parser.add_argument("-v", "--verbose", action="store_true", help="log each file scanned")
    parser.add_argument("--show", action="store_true", help="print exact matches (use fake data only)")
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s"
    )

    path = args.path
    if path.is_symlink() or not (path.is_file() or path.is_dir()):
        parser.error(f"Expected an existing file or directory, not a link: {path}")

    scanned = skipped = total = 0
    print("Secret scanner report", flush=True)
    for file in files_in(path):
        logging.info("Scanning %s", file)
        try:
            findings = scan_file(file)
        except (OSError, ValueError) as error:
            logging.warning("Skipping %s (%s)", file, error)
            skipped += 1
            continue
        scanned += 1
        for number, label, match in findings:
            shown = match if args.show else "[hidden]"
            print(f"{file}:{number} | {label} | {shown}", flush=True)
            total += 1

    print(f"Files scanned: {scanned} | Skipped: {skipped} | Findings: {total}")
    return 0 if scanned else 1


if __name__ == "__main__":
    raise SystemExit(main())
