<div align="center">

# TemplateTrap

**Server-side template injection (SSTI) detector and engine fingerprinter for 13 template engines.**

[![build](https://github.com/BegdeBekir/TemplateTrap/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/TemplateTrap/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/TemplateTrap?label=release&color=orange)](https://github.com/BegdeBekir/TemplateTrap/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

TemplateTrap detects **server-side template injection** with randomised arithmetic probes across 11 template
syntaxes, **re-confirms** every hit with a second random expression, **fingerprints the engine** (Jinja2, Twig, Nunjucks, Liquid,
FreeMarker, Mako, Java EL, Ruby / ERB, Pug, EJS, Smarty, Razor) and then **proves the impact** with read-only, engine-specific
expressions — so you know exactly which exploitation path to follow.

## Features

- **11 syntaxes**: `{{ }}`, `${ }`, `#{ }`, `<%= %>`, `{ }` (Smarty), `@( )` (Razor), `*{ }`, `[[ ]]`, `{{= }}`, `#set`, `<#assign>` …
- **Random arithmetic** (4-digit × 4-digit) so results can never be pre-existing page content.
- **Double confirmation**: a second independent expression must also evaluate before reporting.
- **Engine fingerprinting** with engine-specific behaviour (e.g. `{{7*'7'}}` → `7777777` for Jinja2 vs `49` for Twig).
- **Error-based detection**: optional polyglot that provokes template errors and matches 19 engine error signatures (also Velocity, Thymeleaf, Django, Handlebars, Tornado and Go templates).
- Active scan check per insertion point + context menu for all parameters; evidence requests are attached to issues.
- **Impact proof** (new in 1.4): once the engine is known, read-only expressions show how far an attacker gets — Jinja2's Python object graph and Flask `config`, Twig PHP constants, the Nunjucks `Function` constructor, FreeMarker's `?new` ObjectConstructor and version, Mako `__import__`, SpEL `T(java.lang.System)`, `RUBY_VERSION`, Node `process.version`, Smarty / Razor runtime versions. No commands are executed; the issue shows the output, says code execution is very likely and gives the usual next payload. Rows read **SSTI + IMPACT PROVEN** with an *Impact* tab per proof.
- **Code-context detection** (new in 1.2): finds injections where your value is already *inside* a template expression (`{{user.<input>}}`, `${…}`, `<%= … %>`) by breaking out with `}}{{…}}`, `}${…}`, `%><%=…%>` and bare expressions — and only reports when both arithmetic **and** string concatenation are evaluated.
- **Reports & saved results** (new in 1.2.1): *Export report…* writes an HTML or Markdown report with the request/response evidence of every finding, and the results tables are saved in the Burp project file, so they are still there after a restart.

## Compared with similar extensions

There is no dedicated server-side template injection extension in the BApp Store; generic scanners such as Backslash Powered Scanner find some cases. TemplateTrap is built only for SSTI:

- **11 template syntaxes** with random arithmetic and a second, independent confirmation before anything is reported.
- **Engine fingerprinting** (Jinja2, Twig, Nunjucks, FreeMarker, Mako, Java EL, ERB, Razor …) and error-based detection with 19 engine signatures.
- **Impact proof**: read-only, engine-specific expressions show the step before code execution, without running commands.
- **Code-context detection** for values that already sit inside a template expression.

## How it works

For each insertion point the baseline is fetched, then every syntax family is tried with `a*b`. If the product appears in
the response (and not in the baseline), a second expression with new random numbers is sent; only if it evaluates too is the
family marked confirmed. Fingerprint probes then narrow down the engine.

## Installation

### Prebuilt JAR (recommended)

1. Download **`TemplateTrap.jar`** from the [latest release](https://github.com/BegdeBekir/TemplateTrap/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **TemplateTrap** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

- Right-click a request → **TemplateTrap: probe for template injection** — results appear in the tab.
- Or run an active scan; the check runs on every insertion point.
- Toggle **Also send error-provoking polyglot** for error-based detection (noisier, but finds blind-ish cases).

## Settings

| Setting | Description |
|---|---|
| Also send error-provoking polyglot | Adds `${{<%[%'"}}%\.` style probe and engine-error matching |

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

| Issue | Severity |
|---|---|
| Server-side template injection (*engine*) | High (Certain with impact proof, otherwise Firm) |
| Template engine error triggered (*engine*) | Medium (Tentative) |

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| TemplateTrap tab and context-menu actions | ✅ | ✅ |
| Active scan check (SSTI probes, fingerprinting and impact proof per insertion point) | ✅ | — |
| Issues in the Dashboard / Target tab | ✅ | — |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/TemplateTrap.jar`.

```bash
git clone https://github.com/BegdeBekir/TemplateTrap.git
cd TemplateTrap
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/TemplateTrap.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.templatetrap` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/TemplateTrap/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/templatetrap/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [WriteProof](https://github.com/BegdeBekir/WriteProof) | Verify broken access control on writes (POST/PUT/PATCH/DELETE) by reading the resource back |
| [SessionLifecycle](https://github.com/BegdeBekir/SessionLifecycle) | Verify sessions/tokens die on logout, password change, expiry, fixation and refresh reuse |
| [ScopeMatrix](https://github.com/BegdeBekir/ScopeMatrix) | Test if an API enforces OAuth token scope, audience, client and expiry (token × endpoint) |
| [ForbiddenMapper](https://github.com/BegdeBekir/ForbiddenMapper) | Map what exists behind a 401/403 and find children where access control is missing |
| [InputTrail](https://github.com/BegdeBekir/InputTrail) | Second-order sink mapper: where stored input resurfaces, for stored XSS and CSV injection |
| **TemplateTrap** (this one) | SSTI detection and template-engine fingerprinting |
| [SSRF-Pivot](https://github.com/BegdeBekir/SSRF-Pivot) | Map what a confirmed SSRF can reach and test whether its URL filter is consistent |
| [PropertyScope](https://github.com/BegdeBekir/PropertyScope) | Mass assignment proven by read-back; data exposure judged against the app's client code |
| [ResetPoison](https://github.com/BegdeBekir/ResetPoison) | Prove password-reset link poisoning with Burp Collaborator, one host input at a time |
| [CacheKey-Mapper](https://github.com/BegdeBekir/CacheKey-Mapper) | Map what a web cache keys on: params, query, path case, slash, Host port, headers, TTL |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Find race candidates, confirm races by state read-back, test attempt-limit bypass races |
| [GraphQL-AccessMatrix](https://github.com/BegdeBekir/GraphQL-AccessMatrix) | Role-based access-control matrix for GraphQL operations, fields and Relay objects |
| [ChunkHunter](https://github.com/BegdeBekir/ChunkHunter) | Find and read the SPA JavaScript chunks your browser never loaded (webpack, Vite, Next.js) |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadExposure](https://github.com/BegdeBekir/UploadExposure) | Audit the stored upload: who can read it, guessable names, serving headers, signed URLs |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
