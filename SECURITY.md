# Security policy

## Supported versions

`goose-iroh` is in early development (`0.x`). Security fixes apply to the `main`
branch and the latest tagged release in `version.txt`.

## Reporting a vulnerability

Do not open public GitHub issues or pull requests for suspected vulnerabilities.
Report security bugs through [GitHub Private Vulnerability
Reporting](https://github.com/Lemon4ksan/goose-iroh/security/advisories/new).

Include the following details in your report:

- Affected module path (for example, `base/endpoint_id.goose`).
- Minimal reproduction code or raw wire bytes that trigger the issue.
- Impact class: bounds failure, relay auth bypass, amplification bug, or
  unbounded resource allocation.

Reports receive an initial triage response within 7 days.

## Scope

The security boundary covers untrusted network bytes and peer messages across:

- Endpoint identity encoding and verification (`EndpointId`, Ed25519 keys).
- Relay handshake authentication, challenge signing, and TLS exporter binding.
- Signed `pkarr` and DNS address lookup records.
- Relay datagram forwarding and NAT traversal candidate validation.

## Out of scope

- Vulnerabilities originating purely in upstream dependencies unless reachable
  through `goose-iroh` APIs.
- Exhaustion of compile-time bounded capacities (`u8[..N]`) when functions
  return explicit failure status without memory corruption or worker aborts.
