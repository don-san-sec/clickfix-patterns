# [ClickFix Pattern Library](https://don-san-sec.github.io/clickfix-patterns/)

Library of regex patterns for detecting ClickFix social engineering attacks, designed to be applied to clipboard contents.

## Overview

### What is ClickFix?

ClickFix is a social engineering technique that tricks users into copying and executing malicious commands. Attackers disguise PowerShell, bash, or other scripts as "fixes" for fake errors—prompting victims to paste dangerous code into their terminal or Run dialog.

### How to Use This Library

This library provides regex patterns organized by severity level that can be applied to clipboard contents to detect potential ClickFix attacks. Meant to be used with browser extensions or other tools that can monitor clipboard contents and apply these patterns to warn users before they execute malicious commands.

![ClickFix Pattern Library](.github/media/banner.png)

## Development

```bash
make setup      # Install dependencies
make test       # Run pattern tests
make docs       # Generate documentation
```

**Testing specific patterns:**

```bash
./scripts/test/run.py critical-01-base64-powershell   # Test single pattern
./scripts/test/run.py                                 # Test all patterns
```

**Pattern structure:**

```
patterns/
├── critical-01-base64-powershell.yaml
├── critical-02-hidden-powershell.yaml
├── high-01-encoded-commands.yaml
├── high-02-iex-download.yaml
└── medium-01-suspicious-patterns.yaml
```

Each YAML pattern contains:
- **name** - Pattern identifier
- **severity** - Risk level (critical/high/medium)
- **description** - Detection intent
- **pattern** - Regex pattern(s)
- **malicious** - Test cases that should match
- **benign** - Test cases that should not match

Patterns are matched case-insensitively with dot-all semantics, in Python (`re.DOTALL`) and in JavaScript (`is` flags). They must stay compatible with both engines and avoid nested unbounded repetition, because clipboard contents can be large.

## References

Technique coverage draws on public ClickFix research and detection content, including:

- [SigmaHQ](https://github.com/SigmaHQ/sigma) ClickFix, FileFix and RunMRU rules
- [Splunk Security Content](https://github.com/splunk/security_content) fake CAPTCHA and command-line obfuscation detections
- [Elastic detection rules](https://github.com/elastic/detection-rules) ClickFix, FakeCaptcha and TerminalFix rules
- [Microsoft Sentinel](https://github.com/Azure/Azure-Sentinel) Run dialog and FileFix hunting queries
- [ClickGrab](https://github.com/MHaggis/ClickGrab) and [clickfix-wiki](https://github.com/clickfix-wiki/clickfix-wiki.github.io) technique and lure catalogs
- [ClickFix Defense Kit for macOS](https://github.com/DareDev256/clickfix-protection-macos) regex evasion cases

Patterns and test cases in this repository are written independently; no rule text is copied from these sources.
