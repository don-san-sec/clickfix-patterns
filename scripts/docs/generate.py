#!/usr/bin/env python3
"""Generate HTML pattern documentation from YAML files for GitHub Pages."""

import json
import os
import re
import subprocess
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

import yaml
from jinja2 import Environment, FileSystemLoader


def get_detection_intent(name: str, description: str) -> str:
    if "Detects" in description:
        parts = description.split("Detects", 1)
        if len(parts) > 1:
            intent = parts[1].split(".")[0].strip()
            return intent

    # Fallback to description first sentence
    first_sentence = description.split(".")[0].strip()
    if first_sentence:
        return first_sentence

    return ""


def clean_regex_for_javascript(pattern: str) -> str:
    cleaned = re.sub(r"\(\?[imsxADSUXJ-]+\)", "", pattern)
    return cleaned


def generate_pattern_id(name: str) -> str:
    return name.replace("_", "-").replace(" ", "-").lower()


DISPLAY_WORDS = {
    "amsi": "AMSI",
    "bitsadmin": "BITSAdmin",
    "bitstransfer": "BitsTransfer",
    "c2": "C2",
    "certreq": "CertReq",
    "certutil": "CertUtil",
    "clickfix": "ClickFix",
    "cmd": "CMD",
    "consentfix": "ConsentFix",
    "dns": "DNS",
    "exe": "EXE",
    "filefix": "FileFix",
    "ftp": "FTP",
    "iex": "IEX",
    "installutil": "InstallUtil",
    "js": "JS",
    "macos": "macOS",
    "ms": "MS",
    "msbuild": "MSBuild",
    "oauth": "OAuth",
    "php": "PHP",
    "powershell": "PowerShell",
    "proxycommand": "ProxyCommand",
    "reexecution": "Re-execution",
    "regasm": "RegAsm",
    "ssh": "SSH",
    "unc": "UNC",
    "uri": "URI",
    "webdav": "WebDAV",
    "wmic": "WMIC",
}


def format_pattern_name(name: str) -> str:
    parts = name.split("-")

    if len(parts) < 3:
        return name
    number = parts[1]
    description = "-".join(parts[2:])
    description_words = description.split("-")
    formatted_description = " ".join(
        DISPLAY_WORDS.get(word.lower(), word.capitalize()) for word in description_words
    )

    return f"[{number}] {formatted_description}"


def extract_malicious_examples(pattern_data: Dict) -> List[str]:
    if "malicious" in pattern_data and pattern_data["malicious"]:
        return pattern_data["malicious"]
    return []


def load_patterns(patterns_dir: Path) -> Dict[str, List[Tuple]]:
    patterns_by_severity = {
        "critical": [],
        "high": [],
        "medium": [],
    }

    for yaml_file in sorted(patterns_dir.glob("*.yaml")):
        pattern_data = yaml.safe_load(yaml_file.read_text())
        severity = pattern_data["severity"]
        if severity in patterns_by_severity:
            patterns_by_severity[severity].append((yaml_file, pattern_data))

    return patterns_by_severity


def prepare_template_data(patterns_by_severity: Dict[str, List[Tuple]]) -> Dict:
    total_count = (
        len(patterns_by_severity["critical"])
        + len(patterns_by_severity["high"])
        + len(patterns_by_severity["medium"])
    )

    severity_configs = [
        ("critical", "Critical", "Critical"),
        ("high", "High", "High"),
        ("medium", "Medium", "Medium"),
    ]

    severities = []
    for severity_key, severity_label, severity_badge in severity_configs:
        patterns = []
        for yaml_file, data in patterns_by_severity[severity_key]:
            regex_pattern = data["pattern"].strip()
            js_regex_pattern = clean_regex_for_javascript(regex_pattern)
            patterns.append(
                {
                    "id": generate_pattern_id(data["name"]),
                    "name": data["name"],
                    "display_name": format_pattern_name(data["name"]),
                    "description": data["description"].strip(),
                    "intent": get_detection_intent(data["name"], data["description"]),
                    "regex": regex_pattern,
                    "js_regex": js_regex_pattern,
                    "malicious_examples": extract_malicious_examples(data),
                }
            )

        severities.append(
            (
                severity_key,
                {
                    "label": severity_label,
                    "badge": severity_badge,
                    "patterns": patterns,
                },
            )
        )

    return {
        "total_count": total_count,
        "severities": severities,
    }


def to_javascript_regex(pattern: str) -> Tuple[str, str]:
    """Convert a Python pattern compiled with DOTALL to a JS source and flags."""
    flags = "s"
    if pattern.startswith("(?i)"):
        pattern = pattern[len("(?i)") :]
        flags = "is"
    if re.search(r"\(\?[imsxADSUXJ-]+\)", pattern):
        raise ValueError(f"Unsupported inline flags for JavaScript: {pattern[:60]}")
    return pattern, flags


def git_output(*args: str) -> str:
    try:
        return subprocess.run(
            ["git", *args], capture_output=True, text=True, check=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def generate_rules_json(output_dir: Path) -> Path:
    """Write every pattern as machine-readable JSON for client-side scanners."""
    patterns_by_severity = load_patterns(Path("patterns"))
    rules = []
    for severity in ("critical", "high", "medium"):
        for yaml_file, data in patterns_by_severity[severity]:
            regex_pattern = data["pattern"].strip()
            js_pattern, js_flags = to_javascript_regex(regex_pattern)
            rules.append(
                {
                    "id": data["name"],
                    "displayName": format_pattern_name(data["name"]),
                    "severity": data["severity"],
                    "description": " ".join(data["description"].split()),
                    "pattern": regex_pattern,
                    "jsPattern": js_pattern,
                    "jsFlags": js_flags,
                    "path": yaml_file.as_posix(),
                    "malicious": data.get("malicious") or [],
                    "benign": data.get("benign") or [],
                }
            )

    rule_set = {
        "source": "https://github.com/don-san-sec/clickfix-patterns",
        "commit": os.environ.get("GITHUB_SHA") or git_output("rev-parse", "HEAD"),
        "committedAt": git_output("log", "-1", "--format=%cI"),
        "generatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "rules": rules,
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    json_file = output_dir / "rules.json"
    json_file.write_text(json.dumps(rule_set, indent=2, ensure_ascii=False) + "\n")
    return json_file


def generate_html_documentation(output_dir: Path):
    patterns_dir = Path("patterns")
    template_dir = Path("scripts/docs")
    patterns_by_severity = load_patterns(patterns_dir)
    template_data = prepare_template_data(patterns_by_severity)
    env = Environment(loader=FileSystemLoader(template_dir))
    env.filters["urlencode"] = lambda s: urllib.parse.quote(s, safe="")
    template = env.get_template("template.html")
    html = template.render(**template_data)
    output_dir.mkdir(parents=True, exist_ok=True)
    html_file = output_dir / "index.html"
    html_file.write_text(html)


def main():
    output_dir = Path("docs")

    print("Generating HTML pattern documentation...")
    generate_html_documentation(output_dir)
    rules_file = generate_rules_json(output_dir)
    nojekyll_file = output_dir / ".nojekyll"
    nojekyll_file.touch()

    print(f"✓ Generated {output_dir / 'index.html'}")
    print(f"✓ Generated {rules_file}")
    print(f"✓ Created {nojekyll_file}")


if __name__ == "__main__":
    main()
