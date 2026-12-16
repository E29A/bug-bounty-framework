# Installation

## Ubuntu (primary)

Use Python 3.11 or newer. Phase 2/3/4 use Python's standard library for HTTP
retrieval, parsing, SQLite workers, and process management, so they add no
runtime dependency. From the repository root:

```sh
sudo apt update
sudo apt install python3 python3-venv python3-pip
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
```

No security tools are installed by this project. Install tools separately
after reviewing official requirements, licensing, and intended use. Use the
vendor's instructions because OS, architecture, and licensing support change.

## Android / Termux

Termux is not a supported primary environment. Phase 2 retrieval and parsing
use standard-library sockets, `http.client`, and `html.parser`; the CLI and
mocked tests were exercised with Python 3.14 on Termux. Android DNS, TLS CA
configuration, filesystem modes, and real policy-host compatibility can vary.
Retrieval failures can use `bbf policy import` with a locally supplied
document. Use Ubuntu for primary supported operation. No Termux-specific
security-tool install instructions are provided.

## Optional tool installations (not installed or enabled by this project)

| Tool | Intended role | Installation documentation |
| --- | --- | --- |
| Tool | Role | Official installation / usage reference |
| --- | --- | --- |
| Burp Suite | HTTP proxy and authorized web assessment | [Download and install](https://portswigger.net/burp/documentation/desktop/getting-started/download-and-install); [command-line launch notes](https://portswigger.net/burp/documentation/desktop/troubleshooting/launch-from-command-line). |
| OWASP ZAP | DAST and web proxy | [Official downloads](https://www.zaproxy.org/download/); [Automation Framework](https://www.zaproxy.org/docs/automate/automation-framework/). |
| CodeQL CLI | Query-based source analysis | [Set up the CLI](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/scan-from-the-command-line/set-up-codeql-cli); [database analyze command](https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-cli-manual/database-analyze). |
| Semgrep | Rule-based source analysis | [CLI documentation](https://semgrep.dev/docs/cli-reference/); [getting started](https://semgrep.dev/docs/getting-started/). |
| Slither | Solidity and Vyper static analysis | [Installation](https://github.com/crytic/slither#how-to-install); [usage](https://github.com/crytic/slither/wiki/Usage). |
| Foundry | Solidity build, tests, and fuzzing | [Foundry installation](https://getfoundry.sh/introduction/installation/); [Forge tests](https://getfoundry.sh/forge/reference/test/). |
| Echidna | Property-based smart contract fuzzing | [Official repository and install instructions](https://github.com/crytic/echidna); [configuration](https://github.com/crytic/echidna/wiki/Configuration). |
| Mythril | EVM symbolic analysis | [Installation documentation](https://mythril-classic.readthedocs.io/en/master/installation.html); [CLI documentation](https://mythril-classic.readthedocs.io/en/develop/). |

The framework's `tool check` command performs a non-executing PATH lookup.
Version probes are disabled until a trusted production sandbox is available;
the command does not install tools. Adapter enablement is a local configuration
switch, not authorization to run the tool. Burp Suite and ZAP execution remains
preview-only in Phase 4. Source-analysis adapters require a local repository,
exact snapshot binding, explicit enablement, and a target-specific
`source-analysis` approval.

Android/Termux is not a supported environment for these external binaries.
CodeQL's Linux support expects glibc; Foundry/Echidna and compiler dependencies
are platform-specific. The Python manager may run on Termux, but tool availability
and execution are not claimed there.
