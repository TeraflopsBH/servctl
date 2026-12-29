# M5 native security review and hardening

Date: 2026-12-29  
Source revision reviewed and verified: `d78c6e8fb2b7243758296756b28ca9737585f113`

## Scope and method

This review covered native command execution, filesystem and recovery paths,
privilege/capability handling, plan confirmation, and secret redaction. The
review was source-based and read-only. No native hostname, account, service,
package, network, storage, or other privileged mutation was performed on the
Zorin development host. Container tests are not treated as VM evidence.

The confirmed findings and their resolutions are tracked below. The schema-1
plan digest and error/exit-code contracts were preserved.

## Confirmed findings

| ID | Severity | Finding | Resolution |
| --- | --- | --- | --- |
| C1 | Medium | Sensitive-value redaction missed quoted JSON keys, whitespace-separated values, common key names, and raw parser errors. | Redaction now covers quoted keys, `=`/`:`/whitespace command forms, option-style names, and additional credential keys. State, configuration, network, and storage parser errors report safe categories and positions rather than echoing input. Error envelopes and records re-redact at their boundaries, `ServctlError` is non-exhaustive, and display summaries are redacted on plan output and state load. Regression tests cover secrets in errors and envelopes. |
| C2 | Low | The plan digest excludes summaries while the interactive prompt used `plan.summary`. | The schema-1 digest remains unchanged for compatibility. The interactive confirmation description is derived only from digest-bound operation type and resource keys. Loaded and emitted plan summaries are redacted display text, not authorization authority. A regression test proves summary changes do not alter the confirmation description. |
| C3 | Low | Atomic native-file replacement could apply the process umask to the original permission bits. | The original mode is applied explicitly with `set_permissions` after temporary-file creation. A subprocess regression test runs the real update path under umask `077` and verifies mode `0644` is preserved. |
| C4 | Low | Timeout handling could join reader threads indefinitely when an escaped descendant retained pipe write ends. | Native command execution now uses nonblocking pipe reads and a single deadline-bounded loop, with no unbounded reader joins. Overflow terminates the child instead of leaving a full pipe blocked. Tests cover an escaped `setsid` descendant and output larger than a pipe buffer. |
| C5 | Low | Read backends used unbounded plain reads, followed symlinks without a root boundary, and joined lsblk names into sysfs paths without validation. | Accounts, system, network, and storage reads now use a shared bounded read-only helper. It resolves approved symlinks only below the canonical root, uses `O_NOFOLLOW` and metadata rechecks on the final file, and does not require root ownership for read-only procfs inputs. Network-manager directory reads use the same boundary. Device names are restricted to a safe charset before sysfs path construction. Tests cover approved symlinks, symlink escape, size limits, and malicious device names. |
| C6 | Medium* | The CLI principal unconditionally received every built-in mutation capability. | The default principal has no mutation capabilities. Hostname and account commands grant only their explicit command capability; reconciliation retains its separate root check. The engine still authorizes the exact plan capability set. Tests verify that one command's capability is not granted to another. |

\* C6 was medium only if capabilities were intended as a real authorization
layer. The effective CLI boundary remains euid 0 plus the confirmation token;
the change removes the misleading blanket grant and makes the layer explicit.

## Additional hardening completed

- Recovery-source reads no longer create missing parent directories; a
  regression test verifies that a read-only failure leaves the filesystem
  unchanged.
- Large command output is rejected promptly, and the runner no longer waits for
  pipe EOF after the child exits when an escaped descendant can hold a pipe open.
- CLI and TUI error rendering re-redacts error records at display time. Plan
  summaries are redacted without changing their digest or structured schema.

## Residual hardening and accepted boundaries

- `Config::load` still accepts an operator-supplied configuration path without
  state-file-style owner/permission checks. The current configuration contains
  only logging/interface settings; equivalent checks are required before adding
  security-relevant settings.
- Native command programs are absolute-path checked and all current call sites
  use fixed constants. An explicit allowlist remains defense-in-depth work, not
  a known reachable injection path.
- Reconciliation intentionally uses a root check without replaying native
  writes, while apply/recovery use confirmation tokens. This asymmetry remains
  documented and accepted; it is not silently changed in this slice.
- Success-path structured JSON is not blindly rewritten. Read models exclude
  secret fields (notably account password field 2), and plan display summaries
  are redacted at boundaries instead.
- M3-03/M3-04, M4-N3+, and M4-S2+ remain gated by their owner decisions and
  safety gates. This review does not authorize those mutations.

## Verification

At `d78c6e8`, `make check` passed:

- formatting and Clippy with `-D warnings`;
- **207 Rust tests**: 76 backend, 11 CLI, 92 core, 7 module unit, 5 conformance,
  and 16 TUI;
- locked release build;
- **37 Python VM tests** and **11 packaging tests**.

Read-only host smoke checks passed for system info, packages, services,
accounts, network interfaces/routes/DNS, storage block devices/mounts/swaps,
and doctor. No host mutation was attempted.

The following disposable Debian 13.8 QEMU runs passed at the same committed
source revision `d78c6e8fb2b7243758296756b28ca9737585f113`:

| Run | Coverage |
| --- | --- |
| `acdd89e5-89f5-4e6a-807d-927d816ee51e` | Network read-only discovery through the hardened command and file paths |
| `291ae3cf-957f-4f34-b846-430b1a2e846c` | Storage read-only discovery, bounded procfs reads, and device-name handling |
| `0cf09535-a4d6-475a-89a9-e34e665218f9` | All advertised read and dry-run/no-change operation conformance |
| `cf6e5828-26cb-4ce4-9792-1e2d5ea12618` | Account create/modify/list, confirmation refusals, and exact automatic rollback |

Evidence is under `target/vm-evidence/qemu-debian-13/runs/<run-id>/`.
These are development VM results for the named configuration, not release
acceptance or a substitute for the remaining owner publication/signing/CI gates.
