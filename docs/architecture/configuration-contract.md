# Configuration and diagnostic logging contract

- Status: Implemented bootstrap schema; future migration and release policy pending
- Schema version: 1
- Scope: servctl-owned application configuration and read-side diagnostics

## Configuration loading

The default configuration path is `/etc/servctl/servctl.toml`. The CLI also accepts `--config PATH` for an explicit read-only configuration file. A missing default or explicit file uses safe defaults and does not create the file or any directories.

Configuration is read only. Loading it must not write native configuration, privileged state, journals, audit records, or mutation locks. Unprivileged read commands do not require root-owned state directories.

## Schema

```toml
schema_version = 1

[core]
log_level = "info" # error, warn, info, debug, or trace

[interface]
color = true
```

The fields have these defaults when omitted:

| Field | Default |
|---|---|
| `schema_version` | `1` |
| `core.log_level` | `info` |
| `interface.color` | `true` |

Unknown fields and unknown schema versions are rejected with an actionable `invalid_input` error. TOML parse errors include the configuration path and parser diagnostic. Other read failures are reported without attempting a fallback mutation or privileged write. Future schema migrations require an explicit versioned contract; unknown versions are never silently reset.

## Diagnostic logging

`DiagnosticLogger` writes diagnostics only to stderr. JSON stdout remains free of prompts, progress, and log records. The configured level filters messages from `error` through `trace`; the default `info` level suppresses debug and trace messages.

Diagnostic messages pass through the same sensitive-value redaction helper used by error envelopes. Callers must still avoid including secrets in messages. Diagnostic logging is not the mutation audit system: mutation audit, journal, retention, and recovery requirements remain in the state contract and are not implemented by this read-side logger.

## Engine context

The composition root loads and validates configuration before constructing the read engine. `LocalReadContext` carries the validated `Config` together with read-only ports and capabilities. A future engine-created `ExecutionContext` must receive only the configuration and permissions approved for the exact operation plan; it must not receive an unrestricted configuration or mutation authority.

## Verification

The bootstrap tests cover missing-file defaults without writes, partial configuration defaults, unknown fields, unknown schema versions, log filtering, and redaction. CLI smoke tests cover a custom debug configuration, stderr diagnostics with valid JSON stdout, and invalid-schema JSON errors with exit code `2`.
