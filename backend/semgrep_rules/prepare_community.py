"""Build the local experimental Python ruleset from the pinned upstream tree."""

import argparse
from hashlib import sha256
from pathlib import Path

import yaml


REVISION = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
EXPECTED_RULES = 260


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help=f"Extracted official semgrep-rules archive at {REVISION}")
    parser.add_argument("output", type=Path, help="Local output YAML")
    args = parser.parse_args()
    rules = []
    identifiers = set()
    for path in sorted((args.source / "python").rglob("*")):
        if path.suffix not in {".yaml", ".yml"}:
            continue
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            continue
        for rule in document.get("rules", []):
            if "python" not in rule.get("languages", []) or not rule.get("metadata", {}).get("cwe"):
                continue
            namespace = path.parent.relative_to(args.source).parts
            identifier = ".".join((*namespace, rule["id"]))
            if identifier in identifiers:
                raise ValueError(f"Duplicate rule ID: {identifier}")
            identifiers.add(identifier)
            rules.append({**rule, "id": identifier})
    if len(rules) != EXPECTED_RULES:
        raise ValueError(f"Expected {EXPECTED_RULES} rules, found {len(rules)}")
    output = yaml.safe_dump({"rules": rules}, sort_keys=False, allow_unicode=True).encode("utf-8")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(output)
    print(f"{len(rules)} rules · {REVISION} · SHA-256 {sha256(output).hexdigest()}")


if __name__ == "__main__":
    main()
