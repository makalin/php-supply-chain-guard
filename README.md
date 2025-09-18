# php-supply-chain-guard

**CLI that audits PHP binary extensions for backdoors**
*No mainstream tool focuses on `.so`/`.dll` PHP extensions today.*

![Status](https://img.shields.io/badge/status-alpha-orange) ![License](https://img.shields.io/badge/license-MIT-black) ![PHP](https://img.shields.io/badge/PHP-8.1%2B-777bb3) ![OS](https://img.shields.io/badge/OS-Linux%20%7C%20Windows%20%7C%20macOS-444)

---

## Why

* Supply-chain attacks increasingly target native extensions, not just Composer packages.
* Detects hidden payloads in `.so`/`.dll`/`.dylib` that load into PHP via `extension=` or `dl()`.
* Designed for CI pipelines and local vetting of vendor drops.

---

## Features

* 🔍 **Binary metadata audit:** ELF/PE/Mach-O parsing, section entropy, packed/stripped flags, RWX pages, timestamp anomalies.
* 🧩 **Symbol & import heuristics:** Suspicious exports/imports (e.g., `WinExec`, `system`, `curl_easy_perform`, raw socket ops).
* 📜 **String scanning:** YARA-like rules for URLs, C2 beacons, PHP INI hooks, obfuscation markers.
* 🔏 **Signature checks:** Authenticode (PE) presence & chain info on Windows; code-signing metadata where available.
* 🧾 **Hashing:** SHA-256 + SBOM (CycloneDX) generation; reproducible manifests.
* 🧠 **Baselines:** Pin known-good hashes; fail on drift.
* 🧪 **Runtime lens:** Optionally enumerates **currently loaded** PHP extensions for live audit.
* 📤 **Reports:** Human, JSON, SARIF, GitLab SAST; exit codes for CI.
* ⚙️ **Configurable:** Rule packs & allowlists per project.

---

## Install

```bash
# PHAR (recommended)
curl -L https://example.com/php-supply-chain-guard.phar -o pscg.phar
chmod +x pscg.phar && sudo mv pscg.phar /usr/local/bin/pscg

# Composer (global)
composer global require vendor/php-supply-chain-guard
export PATH="$HOME/.composer/vendor/bin:$PATH"
```

---

## Quick start

```bash
# Scan compiled extensions referenced by php.ini
pscg scan --php-ini $(php --ini | awk '/Loaded Configuration/{print $4}')

# Scan a directory of binaries
pscg scan ext/ build/ /usr/lib/php/20230831

# Audit currently loaded extensions in this PHP runtime
pscg scan --loaded

# Generate SBOM & JSON report
pscg scan ext/ --sbom sbom.json --json report.json

# Create a baseline of known-good hashes
pscg baseline create ext/ --out pscg-baseline.lock

# Verify against baseline (CI-safe)
pscg baseline verify --lock pscg-baseline.lock ext/
```

---

## Commands

```
pscg
  scan            Scan files/dirs and php.ini referenced extensions
  baseline
    create        Produce hash+metadata lockfile from inputs
    verify        Validate current binaries against lockfile
  diff            Compare two trees or SBOMs
  sbom            Generate CycloneDX JSON
  verify          Verify signatures (where supported)
  rules
    list          Show active rules and severities
    test          Run custom rule file against a sample
```

### Common flags

```
--php-ini <file>           Parse extensions from php.ini
--loaded                   Inspect extensions loaded in current PHP
--json <file>              Write JSON report
--sarif <file>             Write SARIF report
--sbom <file>              Write CycloneDX SBOM
--rules <dir|file>         Extra rule pack(s)
--allow <glob|sha256>      Allowlist item(s)
--severity <level>         min: info|low|medium|high|critical
--fail-on <level>          exit nonzero when >= level found
--threads <n>              parallel workers
--no-color                 plain output
--verbose                  debug logs
```

---

## Output (human)

```
$ pscg scan ext/
[HIGH]  ext/evil.so
  - entropy .text: 7.92 (packed/obfuscated)
  - RWX segment present
  - imports: system, curl_easy_perform
  - suspicious string: "http://198.51.100.23/c2"
[LOW]   ext/imagick.so (stripped, no symbols)
OK     ext/opcache.so

Summary: 1 high, 1 low, 12 ok | failed (threshold: high)
Exit code: 3
```

## Output (JSON)

```json
{
  "summary": {"high":1,"low":1,"ok":12,"failed":true},
  "items": [
    {"path":"ext/evil.so","sha256":"...","flags":["rwx","packed"],
     "imports":["system","curl_easy_perform"],
     "strings":[{"match":"http://198.51.100.23/c2","rule":"net_c2"}],
     "severity":"high"}
  ]
}
```

---

## Configuration

`pscg.yaml`

```yaml
severity: low
fail_on: high
rules:
  - rules/builtin
  - rules/org-extra.yar
allow:
  - sha256: 8d2c5b...          # known-good vendor build
  - path: ext/imagick.so
scan:
  include: ["ext/**", "/usr/lib/php/**"]
  exclude: ["**/*.dbg", "**/*.pdb"]
signing:
  authenticode: true
```

---

## CI usage

### GitHub Actions

```yaml
name: supply-chain-guard
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: PHP setup
        uses: shivammathur/setup-php@v2
        with: { php-version: '8.3' }
      - name: Install pscg
        run: |
          curl -L https://example.com/php-supply-chain-guard.phar -o pscg.phar
          chmod +x pscg.phar
      - name: Scan extensions
        run: |
          ./pscg.phar scan ext/ --json pscg.json --sarif pscg.sarif --fail-on high
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: pscg.sarif }
```

### GitLab CI

```yaml
audit:
  image: php:8.3-cli
  script:
    - curl -L https://example.com/php-supply-chain-guard.phar -o pscg
    - chmod +x pscg
    - ./pscg scan ext/ --gitlab-sast pscg-sast.json --fail-on high
  artifacts:
    reports:
      sast: pscg-sast.json
```

---

## Exit codes

* `0` — no issues at/above threshold
* `2` — configuration error
* `3` — findings ≥ `--fail-on`
* `4` — baseline drift
* `5` — signature verification failure

---

## Supported targets

* ELF (`.so`) on Linux, PE (`.dll`) on Windows, Mach-O (`.dylib`) on macOS.
* PHP 8.1+ (CLI). Works without Composer projects; pure binary scanning.

---

## Rule packs

* Built-in heuristics for:

  * RWX segments, high entropy sections, UPX/packers
  * Dangerous imports/exports, `dlopen`/`LoadLibrary` chains
  * Self-modifying code hints, `ptrace`, raw sockets
  * Suspicious strings: URLs, IPs, base64 blobs, cron/TaskScheduler hints

Custom rules:

```bash
pscg rules test --rules rules/custom.yar ext/sample.so
```

---

## Baselines & drift

1. Create once on a trusted machine: `pscg baseline create ext/ -o pscg-baseline.lock`
2. Commit lockfile.
3. Verify in CI: `pscg baseline verify --lock pscg-baseline.lock ext/`

---

## Security model & limitations

* Heuristic/static analysis; **no sandboxed execution**.
* Signature checks report presence/chain info; do not imply trust.
* Not a malware oracle—treat **high** findings as *investigate immediately*.
* For network or VT lookups, integrate externally in your pipeline and feed results via JSON merge.

---

## Roadmap

* DWARF/PDB symbol insights
* Deeper Authenticode chain validation on Linux/macOS
* Rule telemetry & learning mode
* Quarantine helper for CI
* Optional disassembly snippets in reports

---

## Contributing

PRs welcome: new rules, parsers, integrations, sample corpora.
Run `make test` and attach test fixtures (`/tests/fixtures`).

---

## License

MIT © Mehmet T. AKALIN
