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

# Sync a role manifest dynamically (no rebuild needed when platform actions/taxonomies evolve)
cargo run --locked -p gearup-mcp-cli -- sync --role demand --server https://gearup.kr --manifest-sha256 <sha256>

# Start local MCP server over stdio
cargo run --locked -p gearup-mcp-cli -- mcp --stdio

# Start authenticated loopback Streamable HTTP MCP server
cargo run --locked -p gearup-mcp-cli -- mcp --http 127.0.0.1:0
```

## Security & License Guarantees

- `#![forbid(unsafe_code)]` across all five crates.
- Zero database drivers, zero platform secrets, zero hardcoded business taxonomies.
- 100% permissive dependency licenses (MIT / Apache-2.0 / BSD / ISC / Zlib / Unicode-3.0); bundled test font `Pretendard-Regular.ttf` is licensed under SIL OFL 1.1 (`crates/gearup-floorplan/tests/fixtures/OFL.txt`).
