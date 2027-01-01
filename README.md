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

# Sign in with the browser. This also detects the role and company and syncs that role's manifest
cargo run --locked -p gearup-mcp-cli -- login --server https://gearup.kr

# Or sign in with a token. It is only ever sent to GEARUP_TOKEN_ORIGIN and takes precedence over a login
export GEARUP_TOKEN=<token> GEARUP_TOKEN_ORIGIN=https://gearup.kr

# Sync again later (no rebuild needed when platform actions/taxonomies evolve)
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

# Check the login, environment, session, server and local engines
cargo run --locked -p gearup-mcp-cli -- doctor

# Attach a local file to an action, or save the file that an action answers with
cargo run --locked -p gearup-mcp-cli -- actions run <action-id> --input-json '{}' --attach file=./scan.pdf
cargo run --locked -p gearup-mcp-cli -- actions run <action-id> --input-json '{}' --out ./quote.pdf

# Delete the stored login and session from this computer
cargo run --locked -p gearup-mcp-cli -- logout
```

## Browser Sign-in

- `login` uses OAuth 2.1 with PKCE (S256) and a one-time callback on `127.0.0.1`. `--no-open` only prints the address, `--role` picks the role, and `--timeout-secs` (default 300) limits the wait.
- The sign-in addresses must be on the server's own origin. Otherwise the command fails with `LOGIN_ORIGIN_MISMATCH` and sends nothing there.
- A request to the callback without the `state` of this sign-in gets a `400` and is ignored. The command keeps waiting for the real answer, a refusal, or the timeout.
- The tokens are kept in `GEARUP_CREDENTIALS_FILE`, or else in `credentials.json` beside the session file (`~/.gearup`), with mode `0600` on Unix. No command prints them. A new folder and `~/.gearup` get mode `0700`. Another existing folder keeps its mode, but is refused if everybody can write to it.
- A stored login is only used for the origin that issued it, and only while `GEARUP_TOKEN` is not set. `login` fails with `TOKEN_ENV_CONFLICT` while that variable is set.
- A token is renewed within 60 seconds of its end, or once after a `401`. If the server refuses, the command fails with `LOGIN_REQUIRED`. If the server cannot be reached or has a fault, the login is kept and the error says so (`NETWORK_ERROR`, `HTTP_503`).
- If the account has several roles and no default, `login` keeps the login and fails with `ROLE_SELECTION_REQUIRED`. Then run `sync --role <role>`. It uses the server of the login, including its path.
- If only the sync after a sign-in fails, the answer has `loggedIn: true`. It is `false` if the server turns the new login itself down.
- A new login replaces the session. The role, scope, cached choices and manifest of the previous account are deleted before the new tokens are stored. Only the origin that `GEARUP_TOKEN` is pinned to stays. An access cap returns if that sign-in syncs the same company. A command that is under way keeps the login it started with for all its requests, and then fails with `SESSION_CHANGED` instead of saving. If it was the first use and had no session yet, it fails with `LOGIN_CHANGED`.
- A session belongs to the login it was synced with. Session files at other paths can share the login through `GEARUP_CREDENTIALS_FILE` or the same folder. After a new login or a `logout` they count as no session until the next `sync`. The same holds for a session that was synced with `GEARUP_TOKEN` and is then used without it.
- `logout` deletes the local files. It does not revoke the tokens on the server.

## Roles and Scopes

- `--server` is optional for `sync`. Without it, `sync` uses the server of the session, then `GEARUP_SERVER`, then the server of the stored login. If there is none, it fails with `SERVER_REQUIRED`.
- `--role` is optional for `sync` and `mcp`. Without it, `sync` asks `GET /api/mcp/whoami`. If the account has several roles and no default, it fails with `ROLE_SELECTION_REQUIRED` and lists them. Several companies or lanes with none active give `SCOPE_SELECTION_REQUIRED`.
- `mcp --role <role>` pins the server: every other role fails with `CROSS_ROLE_FORBIDDEN`. Without `--role`, the server follows the current session, and agents can use `gearup.whoami` and `gearup.switch_context`.
- If there is no session yet, an MCP server without `--role` signs in on first use with the stored login, or from `GEARUP_SERVER`, `GEARUP_TOKEN` and `GEARUP_TOKEN_ORIGIN`.
- Company owners and delegates, supplier owners and staff, and supporter lanes are checked locally before a call. The gateway remains the authority.
- `sync --demand-access delegate` or `--supplier-access staff` caps the access on that company. The cap holds across `sync` and `switch`, whatever the gateway grants, until you ask for `owner` or select another company or role.

## GearUp Remote

| Role | Installer | Launch page | MCP tools |
| --- | --- | --- | --- |
| `demand`, `supplier` | Host, `GearUpRemote.exe` | `/remote/launch` | `gearup.remote_info`, `gearup.remote_download`, `gearup.remote_launch_guide` |
| `supporter` | Controller, `GearUpRemote.Setup.exe` | `/remote/launch` | same |
| `admin` | Controller, `GearUpRemote.Setup.exe` | `/admin` | same |

- An answer that names another role's installer fails with `REMOTE_ARTIFACT_ROLE_MISMATCH`. An unreleased or disabled installer fails with `REMOTE_UNAVAILABLE`.
- The token goes only to the gateway. The redirect to the storage host is followed by a separate client without a token or cookies, up to 256 MiB. Every address has to use HTTPS and must not be `localhost`, an IP address that is not public, or a name that resolves to one. This client connects directly and ignores proxy variables, because a proxy would resolve the name again. Only a server on loopback may use those addresses, also over HTTP.
- The file appears under its final name only after its SHA-256 matches. Otherwise the download is deleted and the command fails with `REMOTE_SHA256_MISMATCH`. The CLI does not check the Authenticode signature; Windows shows the publisher when you start the installer.
- MCP downloads stay beneath `GEARUP_FILE_ROOT` (default folder `gearup-remote`). The folder is named relative to it, and no part of it may be a symbolic link. No command starts the installer. Only `remote launch --open` opens the launch page in a browser, and MCP tools cannot do that.

## Diagnosis

- `doctor` runs six checks: `credentials`, `token`, `file_root`, `session`, `remote` and `engines`. Each has a `status` (`pass`, `warn`, `fail` or `skipped`), a `summary`, a `remediation` and `details`. The report always goes to stdout. The exit code is `1` only if a check failed.
- It changes nothing and prints no token. An ended access token is reported and not renewed. `--offline` skips `remote`, the only check that connects.

## Files of Actions

- `--out <file>` saves the file in an answer after its size and SHA-256 match, and prints only its description. Otherwise nothing is written and a file that is already there stays. The output must be a new name or a regular file in a folder that exists. This is checked before the action runs, and the folder stays open until the file is saved in it.
- `--attach <dot.path>=<file>` puts a local file of up to 5 MiB into the input and can be repeated. A number in the path is a place in a list. The type comes from the first bytes of the file. `byteSize` and `sha256` are left out where the schema of the action does not allow them. `allOf`, `anyOf`, `oneOf` and references within the schema are followed.
- No part of either path may be a symbolic link, with or without `GEARUP_FILE_ROOT`. This includes links of the system: on macOS write `/private/tmp/a.pdf` and not `/tmp/a.pdf`. With `GEARUP_FILE_ROOT` set, both are relative to it.
- Files are only opened and saved in a folder that the system can hold in place meanwhile. Otherwise the command fails with `FOLDER_NOT_SUPPORTED` and touches nothing there. This is so on Linux without `/proc`, and on macOS for volumes without `/.vol`, as some network and USB drives are. Use a folder on a local disk.
- A command uses the session and login that it read at its start for everything it does.
- `editor open --open` opens the editor in a browser if its address is on the very origin of the server. MCP tools cannot do that.

## MCP Resources and Prompts

- `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list` and `prompts/get` go to the gateway with the login, role and scope of the session. Without a session they fail with `SYNC_REQUIRED`. If the gateway accepts the request but does not know a list method yet, the list is empty. A refused request, such as one with HTTP `401`, always fails.
- Tools that may sign in on first use are not marked as read-only (`readOnlyHint`). With `mcp --role <role>` the server never does that, and the tools that only read are marked as such.
- `floorplan.vectorize` takes `widthMm` and `depthMm` together, or neither for a drawing in pixels. `null` is refused.

## Local Actions, Paths and Exit Codes

- The session file is `GEARUP_SESSION_FILE`, or else `.gearup/session.json` in `HOME`. On Windows `USERPROFILE` is used if there is no `HOME`. An empty variable counts as not set.
- `demand.application.vectorize` runs on this computer. Give `sourcePath`, and `widthMm` and `depthMm` if you know the size of the room. Without them the SVG is in pixels. `unit` in the result is `mm` or `px`. MCP callers can only name files beneath `GEARUP_FILE_ROOT`, relative to it, and no part of the path may be a symbolic link.
- `editor open --base-revision` and `baseRevision` of `editor.open` are optional and go to the gateway as they are. The gateway decides which editors accept one.
- `gearup-media`, `gearup-ooxml`, `gearup-floorplan` and `gearup-landing-validator` print one JSON object and exit with `1` if its `ok` is `false`. A landing page with findings counts as that. If nobody reads the output any more, they exit with `0`.

## Security & License Guarantees

- `#![forbid(unsafe_code)]` across all five crates.
- Zero database drivers, zero platform secrets, zero hardcoded business taxonomies.
- 100% permissive dependency licenses (MIT / Apache-2.0 / BSD / ISC / Zlib / Unicode-3.0); bundled test font `Pretendard-Regular.ttf` is licensed under SIL OFL 1.1 (`crates/gearup-floorplan/tests/fixtures/OFL.txt`).
