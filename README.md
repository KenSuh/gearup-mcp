# GearUp MCP & Deterministic Rust Engines (`gearup-mcp`)

Open-source Rust workspace providing the **GearUp Unified MCP CLI (`gearup`)** and four deterministic, zero-unsafe (`#![forbid(unsafe_code)]`) local processing crates.

## Workspace Crates

| Crate | Purpose |
| --- | --- |
| `crates/gearup-mcp-cli` (`gearup`) | Local MCP server (`stdio` and authenticated loopback Streamable HTTP via `rmcp`) + CLI/REPL proxy that dynamically syncs role-scoped manifests (`/mcp/<role>/manifest`) with SHA-256 verification and zero hardcoded taxonomies or DB drivers. |
| `crates/gearup-media` | Bounded lazy PDF metadata reader (`flate2`, zero `lopdf`), image slicing/cropping/resizing, and seal pixel trimming. |
| `crates/gearup-landing-validator` | Static HTML/CSS/ZIP sandbox validator for supplier landing pages (`html5gum`, fail-closed URL/script/CSP/ZIP bomb checks). |
| `crates/gearup-ooxml` | Surgical byte-preserving HWPX and PPTX XML inspector & patcher (preserving BOM, relationships, and untouched paragraphs). |
| `crates/gearup-floorplan` | Floor-plan raster vectorizer (adaptive RDP), stepped-room boundary/collision checker, and SVG→PNG renderer (`usvg`/`resvg`/`tiny-skia`, NFC Hangul syllable composition). |

## Quick Start

```bash
# Build & verify the entire workspace
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

# Sign in. The token is only ever sent to GEARUP_TOKEN_ORIGIN.
export GEARUP_TOKEN=<token> GEARUP_TOKEN_ORIGIN=https://gearup.kr

# Detect the role and company, then sync that role's manifest (no rebuild needed when platform actions/taxonomies evolve)
cargo run --locked -p gearup-mcp-cli -- sync --server https://gearup.kr

# List every role, company, supplier, supporter lane and delegated workspace, then switch
cargo run --locked -p gearup-mcp-cli -- whoami
cargo run --locked -p gearup-mcp-cli -- switch --role supplier --supplier <code>

# GearUp Remote: show, download and verify the role's installer, then get its launch page
cargo run --locked -p gearup-mcp-cli -- remote info
cargo run --locked -p gearup-mcp-cli -- remote download --out-dir ~/Downloads
cargo run --locked -p gearup-mcp-cli -- remote launch --out-dir ~/Downloads --open

# Start local MCP server over stdio
cargo run --locked -p gearup-mcp-cli -- mcp

# Start authenticated loopback Streamable HTTP MCP server
cargo run --locked -p gearup-mcp-cli -- mcp --transport http --bind 127.0.0.1:0
```

## Roles and Scopes

- `--role` is optional for `sync` and `mcp`. Without it, `sync` asks `GET /api/mcp/whoami`. If the account has several roles and no default, it fails with `ROLE_SELECTION_REQUIRED` and lists them. Several companies or lanes with none active give `SCOPE_SELECTION_REQUIRED`.
- `mcp --role <role>` pins the server: every other role fails with `CROSS_ROLE_FORBIDDEN`. Without `--role`, the server follows the current session, and agents can use `gearup.whoami` and `gearup.switch_context`.
- If there is no session yet, an MCP server without `--role` signs in on first use from `GEARUP_SERVER`, `GEARUP_TOKEN` and `GEARUP_TOKEN_ORIGIN`.
- Company owners and delegates, supplier owners and staff, and supporter lanes are checked locally before a call. The gateway remains the authority.
- `sync --demand-access delegate` or `--supplier-access staff` caps the access on that company. The cap holds across `sync` and `switch`, whatever the gateway grants, until you ask for `owner` or select another company or role.

## GearUp Remote

| Role | Installer | Launch page | MCP tools |
| --- | --- | --- | --- |
| `demand`, `supplier` | Host, `GearUpRemote.exe` | `/remote/host` | `gearup.remote_info`, `gearup.remote_download`, `gearup.remote_launch_guide` |
| `supporter`, `admin` | Controller, `GearUpRemote.Setup.exe` | `/remote/launch` | same |

- An answer that names another role's installer fails with `REMOTE_ARTIFACT_ROLE_MISMATCH`. An unreleased or disabled installer fails with `REMOTE_UNAVAILABLE`.
- The token goes only to the gateway. The redirect to the storage host is followed by a separate client without a token or cookies, over HTTPS or loopback, up to 256 MiB.
- The file appears under its final name only after its SHA-256 matches. Otherwise the download is deleted and the command fails with `REMOTE_SHA256_MISMATCH`. The CLI does not check the Authenticode signature; Windows shows the publisher when you start the installer.
- MCP downloads stay beneath `GEARUP_FILE_ROOT` (default folder `gearup-remote`). No command starts the installer. Only `remote launch --open` opens the launch page in a browser, and MCP tools cannot do that.

## Security & License Guarantees

- `#![forbid(unsafe_code)]` across all five crates.
- Zero database drivers, zero platform secrets, zero hardcoded business taxonomies.
- 100% permissive dependency licenses (MIT / Apache-2.0 / BSD / ISC / Zlib / Unicode-3.0); bundled test font `Pretendard-Regular.ttf` is licensed under SIL OFL 1.1 (`crates/gearup-floorplan/tests/fixtures/OFL.txt`).
