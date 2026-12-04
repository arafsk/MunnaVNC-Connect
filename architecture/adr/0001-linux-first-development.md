# ADR 0001: Linux-first development

- Status: Proposed
- Date: 2026-12-04

## Context
The project needs a testable first target before expanding to other platforms.

## Decision
Begin with a Linux LAN proof of concept. Keep platform-specific capture
and input code behind interfaces. Do not finalize the transport until
the protocol and security review is complete.

## Consequences
- Linux can be developed and tested first.
- Other platforms can be added behind stable interfaces.
- Transport and dependency choices remain explicit architecture decisions.
