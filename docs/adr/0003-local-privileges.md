# ADR-0003: Local privilege and trusted computing base

- Status: Proposed for M0 review; required before mutation implementation
- Date: 2026-12-24

## Context

The blueprint requires explicit privilege separation and forbids silent escalation. API and untrusted extension boundaries are deferred.

## Decision

Draft policy for the local executable:

- Ordinary users may perform only reads permitted by OS access and operation policy.
- Mutations require an existing root session or an explicit `sudo servctl` invocation; there is no automatic escalation.
- Do not install a setuid binary, modify sudoers, require polkit, or change SSH authentication by default.
- Distinguish effective OS identity, invoking/audit identity, application capabilities, and actual OS privileges.
- The local executable, built-in modules, and adapters form the privileged trusted computing base; in-process capability checks are policy checks, not sandboxing.
- Future API and plugin execution require separate trust models and enforceable boundaries.

## Considered alternatives

- Running the whole application as root for every command was rejected.
- A setuid helper or polkit broker is not part of the bootstrap.

## Consequences

Read-only commands must not write privileged state. Mutation code remains blocked until this ADR and the operation/state contracts are accepted.

## Verification

Review authorization at dispatch and execution boundaries, test unprivileged reads and denied mutations, and inspect package installation for unintended privilege changes.

## Supersedes

None.
