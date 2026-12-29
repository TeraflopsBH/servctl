# Dependency and license audit

- Date: 2026-12-29
- Scope: complete Cargo dependency graph of the servctl workspace (all crates, all targets in `Cargo.lock`)
- Project license: MIT (ADR-0008)
- Method: `cargo metadata --format-version 1` (full registry resolution), licenses taken from crate manifests

## Summary

**130 packages** in the resolved graph. All are permissively licensed (MIT, Apache-2.0, or equivalent permissive terms). **No GPL, AGPL, or other copyleft license applies to the Linux build.** The five servctl workspace crates are MIT.

## License distribution

| License | Packages | Notes |
| --- | --- | --- |
| MIT OR Apache-2.0 (and ordering variants) | ~100 | Dual-permissive, standard Rust ecosystem choice |
| MIT only | ~25 | clap ecosystem helpers, crossterm, ratatui, tokio, etc. |
| Apache-2.0 WITH LLVM-exception OR ... | 3 | `linux-raw-sys`, `rustix`, `wasi` — permissive with LLVM exception |
| Zlib | 1 | `foldhash` — permissive |
| Unlicense OR MIT | 1 | `memchr` — public-domain option available |
| Apache-2.0 OR BSL-1.0 | 1 | `ryu` — Boost Software License, permissive |
| MIT/Apache-2.0 AND Unicode-3.0 | 1 | `unicode-ident` — includes the Unicode data license |
| MIT OR Apache-2.0 OR LGPL-2.1-or-later | 1 | `r-efi` — UEFI-only crate; LGPL is one *option* and the crate is not linked into the Linux build |

## Notable observations

- `r-efi` lists LGPL-2.1-or-later as one of several license options, but it is a UEFI firmware crate and is not part of the Linux target build. No action required; re-review if UEFI targets are added.
- `foldhash` (Zlib), `memchr` (Unlicense OR MIT), and `ryu` (BSL-1.0 alternative) are permissive but less common; their terms are compatible with MIT distribution.
- `unicode-ident` bundles the Unicode-3.0 data license alongside MIT/Apache-2.0; the Unicode license is permissive and requires no source disclosure.
- Windows- and WASI-only crates (`windows-sys`, `winapi`, `wasi`, `wasm-bindgen`) appear in the lockfile but are not linked on Linux; all are permissive regardless.

## Assessment

The dependency graph is compatible with the project's MIT license and with proprietary or open-source redistribution. No copyleft contamination was found. This audit should be rerun before every release (M5 gate) and whenever dependencies change.

## Reproduction

```sh
cargo metadata --format-version 1 | python3 -c "
import json, sys
m = json.load(sys.stdin)
names = {node['id'] for node in m['resolve']['nodes']}
for p in sorted(m['packages'], key=lambda p: p['name']):
    if p['id'] in names:
        print(p['name'], p['version'], p.get('license'))
"
```
