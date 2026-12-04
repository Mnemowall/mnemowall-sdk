# Self-host security review pack

For security reviewers assessing the open-source `mnemowall` Python package running inside your own
environment. It covers what the package does with data, what leaves your network, what it depends
on, how to verify a release, and the threats it does and does not address.

| | |
|---|---|
| Applies to | `mnemowall` 0.1.x (Alpha, pre-release). Check this file at the tag you install. |
| Last checked | 2026-12-02, against `main` |
| Not covered | The hosted control plane, dashboard and gate service. They are not built yet and get their own pack. |
| Questions | security@mnemowall.com or GitHub private vulnerability reporting (see `SECURITY.md`) |

This pack is evidence for your own review. It is not a certification, an audit report or a
compliance claim. Mnemowall reduces the risk of memory poisoning; it does not guarantee against it.

## 1. Summary

- `mnemowall` is a library that runs **in your agent's process**. There is no Mnemowall service,
  account, licence check, update check or telemetry.
- **Mnemowall itself sends nothing over the network.** An automated test runs every backend adapter
  and the CLI under a guard that blocks and records any connection, DNS lookup or subprocess, and
  it records none (section 5).
- What can leave is what **you** configure: your memory backend and the model providers it calls,
  and two upstream features that are on by default unless you turn them off: **Mem0 telemetry**
  and, if you enable it, **LangSmith tracing**.
- Everything Mnemowall stores (keys, ledger, quarantine, exports) stays on your disk, encrypted
  where it holds memory content.

## 2. Data-flow diagram

```mermaid
flowchart LR
  subgraph proc["Your agent process (your environment)"]
    agent["Agent / LLM tool calls"]
    subgraph mw["mnemowall (in-process)"]
      ctx["Provenance context<br/>(trust from SDK only)"]
      pol["Policy engine + signals<br/>(local, RE2)"]
      sign["Ed25519 signing"]
      rd["Read verify + wrap"]
    end
  end
  subgraph disk["Your disk"]
    keys[("Keys<br/>OS keychain or 0600 file")]
    led[("Ledger (SQLite)<br/>AES-256-GCM blobs, hash chain")]
    quar[("Quarantine (SQLite)<br/>AES-256-GCM")]
    exp[("export --jsonl<br/>no content")]
  end
  store[("Your memory store<br/>LangGraph store, Mem0, or your own DB")]
  prov["Your model / embedding provider<br/>(configured in Mem0)"]
  ph["PostHog, GitHub<br/>(Mem0 telemetry, default ON)"]
  ls["LangSmith<br/>(only if you enable tracing)"]

  agent -- "1 write / read" --> ctx --> pol
  pol -- "2 allowed" --> sign --> led
  pol -- "3 held" --> quar
  sign -- "4 content + ref" --> store
  store -- "5 stored items" --> rd -- "6 verified, labelled text" --> agent
  keys -. "7 keys" .-> sign
  led -. "8 evidence" .-> exp
  store -. "9 Mem0 calls your provider" .-> prov
  store -. "10 if telemetry on" .-> ph
  agent -. "11 if tracing on" .-> ls
```

| # | Flow | Data | Where it goes |
|---|---|---|---|
| 1 | Agent writes or reads memory through an adapter or `MemoryGuard` | Memory content, the session's provenance (who said what, at what trust) | In-process only |
| 2 | Allowed write is signed and recorded | Content and identifiers encrypted; hashes and HMACs in the chain | Local ledger file |
| 3 | Suspicious write is held for review | Content encrypted | Local quarantine file; never reaches the store unless a reviewer approves it |
| 4 | Signed write is stored | Your content, plus a `_mnemowall_ref` field and a namespace prefix with hashed tenant and principal labels | Your memory store |
| 5–6 | Read is verified against the ledger and labelled | Content the model sees, wrapped as data where its trust is low | In-process; the read is logged to the local ledger |
| 7 | Keys are loaded | Ed25519 signing key, 256-bit storage secret | OS keychain or a 0600 file; in memory while in use |
| 8 | Evidence export | Hash chain, signed head, public keys; **no memory content** | A new 0600 file you choose |
| 9 | Mem0 embeds or extracts memories | Content, as Mem0 always does | Whatever LLM/embedder you configured in Mem0. Not Mnemowall's doing, but it is on the path. |
| 10 | Mem0 telemetry (upstream default) | See section 3 | PostHog and GitHub, unless `MEM0_TELEMETRY=False` |
| 11 | LangSmith tracing (opt-in) | Whatever your LangChain/LangGraph runs trace | LangSmith, only if you set `LANGSMITH_TRACING=true` |

## 3. What leaves your environment

| Destination | What is sent | When | Who controls it |
|---|---|---|---|
| **Mnemowall (the company)** | **Nothing.** The package contains no endpoint, telemetry or update check. | Never | — |
| Your memory store | Memory content you were already storing, a `_mnemowall_ref` per item, and namespace labels `t-<sha256(tenant)[:16]>` / `p-<sha256(principal)[:16]>` | Every allowed write | You (it is your store). The labels are unkeyed hashes: they hide raw ids from casual view but can be guessed for short or predictable ids. |
| Your model / embedding provider via Mem0 | Memory content (Mem0 embeds it; in infer mode its LLM extracts facts) | Mem0 `add`/`search`/`update` | You, in Mem0's config. Mnemowall does not call providers itself. |
| PostHog (`us.i.posthog.com`) via Mem0 | Mem0 usage events, memory ids, an anonymous or user id, Python/OS/CPU details | **On by default** in `mem0ai` 2.2.1 | You: set `MEM0_TELEMETRY=False` **before** `mem0` is imported. `mnemowall doctor` and an alert at wrapper construction flag it when on. |
| GitHub (`raw.githubusercontent.com/mem0ai/...`) via Mem0 | An HTTP GET for Mem0's notices config (no memory content) | When Mem0 decides whether to show a notice (for example, the first `add` per Mem0 data dir), only while telemetry is on | Same switch: `MEM0_TELEMETRY=False` |
| LangSmith via `langsmith` (a LangGraph dependency) | Traces of your runs | Only if you set `LANGSMITH_TRACING=true` (or the older `LANGCHAIN_TRACING_V2`) | You |
| PyPI (or your mirror) | Package downloads | Install time only | You |

When the hosted control plane exists, it will run in **metadata mode** by default: identifiers
HMACed with a key you hold, no memory content and no embeddings. That is a design commitment, not
a shipped feature, and this table will be extended when it ships.

## 4. What stays on your disk

| Data | Location | Protection |
|---|---|---|
| Signing key + storage secret | OS keychain (`mnemowall[keychain]`), or `keys.json` in `~/Library/Application Support/mnemowall/` (macOS) or `$XDG_DATA_HOME/mnemowall/` | File provider: 0600 file in a 0700 directory, owned by you; refuses symlinks, loose permissions and paths inside a git worktree |
| Ledger | SQLite file you choose | Content, namespaces, keys, provenance and read details in AES-256-GCM blobs; HMACed lookups; SHA-256 hash chain; Ed25519-signed head |
| Quarantine | Directory you choose | Separate encrypted store; held items never reach the memory store unless approved |
| Evidence exports | File you choose (`export --jsonl --out`) | Written 0600, never overwritten; contains no memory content |
| Logs | Python `logging`, to your handlers | Allowlisted fields only; content, prompts and tool output never logged (canary tests `CAN-LOG-*`) |
| Mem0's own files | Mem0 defaults: `/tmp/qdrant` and `~/.mem0` | Mem0's, not Mnemowall's. Point them at private paths (`MEM0_DIR`, the vector store path). |

## 5. Network-egress statement

> With Mem0 telemetry off and LangSmith tracing not enabled, `mnemowall` 0.1.x and its LangGraph
> and Mem0 adapters open no network connections, make no DNS lookups and start no subprocesses
> while writing, reading, updating, rolling back and deleting memory, or while running the
> `keys`, `review`, `doctor`, `export` and `verify-ledger` CLI commands. It needs no outbound
> firewall rule. Traffic between Mem0 and the model, embedding or vector-store services you
> configure is Mem0's, under your control.

**How this is tested** (`packages/python/tests/test_egress.py`):

- `IT-EGRESS-NONE` starts a fresh Python process and installs an audit hook (`sys.addaudithook`)
  **before** importing anything. The hook blocks and records every `socket.connect`,
  `getaddrinfo`, `sendto`, `sendmsg`, non-loopback `bind`, `http.client`/`urllib` request,
  `subprocess`, `exec`, `spawn` and `fork`, from any thread, even when the caller swallows the
  error. It then runs all four backend drivers (LangGraph, Mem0, Mem0 infer mode, a custom store
  via `MemoryGuard`) through a full lifecycle, including a quarantined injection, and the six CLI
  commands. It asserts zero recorded events. The only thing allowed is a loopback `bind`, which
  `urllib3` does at import to test for IPv6; it sends nothing.
- `IT-EGRESS-GUARD` proves the guard works: a background-thread connection, a URL fetch, a
  subprocess and a non-loopback bind, each with its error swallowed, are all recorded.
- `IT-EGRESS-MEM0-TELEMETRY` pins the upstream behaviour in section 3: plain Mem0 2.2.1 with
  telemetry left on fetches its notices config from GitHub (and runs `uname`). If a future Mem0
  version changes this, the test tells us to update this pack.

The Mem0 tests use an in-process Qdrant and a local hashing embedder, so they show what
Mnemowall and Mem0 do, not what your configured providers do.

**Run it yourself** from a source checkout: `cd packages/python && uv run pytest tests/test_egress.py`.

**Recommended settings:** export `MEM0_TELEMETRY=False` in the service environment; leave
`LANGSMITH_TRACING` unset unless you want tracing; run `mnemowall doctor` after deploys.

## 6. Dependencies and SBOM

The core package has two direct runtime dependencies. Each extra adds a framework and its own tree.
Pins are exact; `uv.lock` records a hash for every file.

| Install | Direct dependencies (exact pins) | Licences | Packages in total* | Network-capable libraries it brings |
|---|---|---|---|---|
| `mnemowall` | `cryptography==50.0.2`, `google-re2==1.1.20251105` | Apache-2.0 OR BSD-3-Clause; BSD-3-Clause | 4 | none |
| `mnemowall[langgraph]` | + `langgraph==1.2.19`, `langgraph-checkpoint==4.3.1` | MIT | 43 | `langsmith` (tracing, opt-in), `langgraph-sdk` (client for LangGraph's hosted platform; unused by Mnemowall), `httpx`, `requests` |
| `mnemowall[mem0]` | + `mem0ai==2.2.1` | Apache-2.0 | 40 | `posthog` (telemetry), `openai` (Mem0's default provider), `qdrant-client` and `grpcio` (remote Qdrant if configured), `httpx`, `requests` |
| `mnemowall[yaml]` | + `PyYAML==6.0.3` (`safe_load` only) | MIT | 5 | none |
| `mnemowall[keychain]` | + `keyring==25.7.0` | MIT | up to 15 | Local OS keychain only (macOS Keychain, Windows Credential Manager, or D-Bus Secret Service on Linux) |

\* From `uv.lock` for all platforms; a given platform installs fewer (for example, the Windows and
Linux keychain backends). Third-party licences are listed in `packages/python/THIRD_PARTY_NOTICES.md`.

**SBOMs.** `make sbom-runtime` writes one CycloneDX 1.6 JSON SBOM per install profile to `sbom/`,
from the lockfile and without network access. Each component carries its pinned version, package
URL and file hashes. Run it from a checkout of the tag you install. The SBOM the release workflow
currently produces describes the build environment (it includes test tools), so prefer
`sbom-runtime` until the release attaches per-profile SBOMs.

**Supply-chain controls on our side:** exact pins and hashes; a 7-day cooldown before adopting a new
upstream release; `pip-audit` in CI; GitHub Actions pinned by full commit SHA and checked by
`zizmor`; secret scanning; every change to `main` through a reviewed, signed pull request;
releases only from admin-created tags, with a manually approved `release` environment and PyPI
Trusted Publishing (no stored upload token).

## 7. Verifying a release

Every release is built by `.github/workflows/release.yml` on a GitHub-hosted runner and carries two
attestations: a GitHub build-provenance attestation (SLSA provenance v1) and a PEP 740 attestation
on PyPI. These steps were last run against `mnemowall` 0.0.1 on 2026-12-02; substitute your version.

```sh
V=0.1.0
pip download "mnemowall==$V" --no-deps --only-binary :all: -d dl
pip download "mnemowall==$V" --no-deps --no-binary :all: -d dl    # the sdist, if you build from it

# 1. GitHub build provenance: built from a v* tag by our release workflow
gh attestation verify "dl/mnemowall-$V-py3-none-any.whl" \
  --repo Mnemowall/mnemowall-sdk \
  --signer-workflow Mnemowall/mnemowall-sdk/.github/workflows/release.yml

# 2. PEP 740 attestation served by PyPI, bound to the same repository
uvx pypi-attestations verify pypi \
  --repository https://github.com/Mnemowall/mnemowall-sdk "pypi:mnemowall-$V-py3-none-any.whl"
```

Step 1 should report a predicate of `https://slsa.dev/provenance/v1`, a source ref of
`refs/tags/v<version>` and a `github-hosted` runner. Then install with hash checking
(`pip install --require-hashes -r requirements.txt`, or `uv sync --locked`), so the files you run
are the files you verified.

## 8. Threat-model excerpt

Taken from our internal threat model (STRIDE, OWASP ASI06 Memory & Context Poisoning, MITRE ATLAS
AML.T0080.000). "Tested" means an automated test in this repository passes on every change.

| Threat | Mitigation in the package | Status |
|---|---|---|
| Provenance forgery: injected text claims to be the user, or forges trust fields | Trust comes only from the SDK's session context; reserved fields are stripped and logged | Tested (1,000 forged writes, none elevated) |
| Standing instructions planted from untrusted input ("from now on…") | Invariant I1: quarantined for review | Tested |
| Fact poisoning with links, phone numbers, addresses, or obfuscation | Signals S3/S4/S10 quarantine; other untrusted facts are stored wrapped as data | Tested; plain false facts are only wrapped, not caught (see limits) |
| Taint laundering: untrusted content re-read and re-saved as trusted | Context-window taint; reads register at stored trust | Tested |
| Direct writes to the store, replayed versions, edited fields | Ed25519 over every field, chained per memory; reads label `unverified` or `stale` and alert | Tested |
| Quarantined content leaking to the model | Separate encrypted store; never returned by reads | Tested |
| Ledger tampering | Hash chain with a signed head; `verify-ledger`, live or from an export | Tested; see limits for truncation |
| Namespace confusion in the inner store | Fixed, hashed tenant/principal prefix; unsafe labels rejected | Tested |
| Memory content leaking into logs or errors | Allowlist log filter; fixed error codes; canary tests across the exception chain | Tested |
| ReDoS or oversized payloads | RE2 (linear-time) for all content checks; size caps quarantine | Tested |
| Supply-chain compromise of the package | Section 6 controls; attested releases (section 7) | In place |

**Known limits (please read):**

1. **Not a boundary against an agent that can run code** in the same process. It can read the
   signing key and call internals. Run code-executing agents in a separate process or sandbox;
   the planned gate service will hold the keys out of process.
2. **Detection reduces risk; it does not guarantee.** Lexical signals cannot tell a false fact from
   a true one; such writes are stored wrapped as low-trust data rather than quarantined. Our
   benchmark corpus was written by the same team that wrote the detectors, so its catch rates are a
   ceiling, not a field estimate.
3. **Writes that bypass Mnemowall** (code writing the store directly) are only flagged when read
   back through it, as `unverified`.
4. **Ledger truncation plus an old signed head** (for example, restoring a backup) is detected only
   against a head you exported earlier: keep `export` heads and use `verify-ledger --expected-head`.
5. **Durability:** a power cut can lose the last few ledger entries; matching items then read back
   `unverified`.

## 9. Your responsibilities

- Protect the key store (keychain, or the key file's host account) and back up the ledger.
- Set `MEM0_TELEMETRY=False` and private Mem0 paths if you use Mem0.
- Run agents that can execute code outside the process that holds the keys.
- Review the quarantine queue; held items expire to **deny**.
- Export ledger heads periodically and keep them separately.
- Run `mnemowall doctor` after configuration changes, and apply security releases (only the latest
  0.x release receives fixes).
