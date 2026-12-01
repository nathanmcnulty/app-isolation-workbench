# Read-only Sandbox protocol research

AIW admits trusted Store CLI registrations from 0.8.107.0 upward when the
reported version and supported wire format agree with the package. Preparation
binds the exact provider into each plan. Retained approvals and observations
keep their original provider identities.

The opt-in `research-sandbox-protocol` feature adds the
`sandbox_protocol_capture` example. It is excluded from default builds and accepts
no arguments, command strings or provider paths. It uses the existing static
Store/package/catalog verification, holds the provider file, and invokes only
`--version`, `--help`, `list --raw`, and the four fixed `start`, `list`, `connect`
and `stop` commands with `--help` through the existing suspended, job-bound
launcher. The verb-specific calls request help only; no session mutation or exec
operation is requested. Build it in the selected shared cache after the normal
`scripts/build-storage.ps1` preflight; use the existing target-specific static CRT
setting for a clean worker. Do not create another target directory for research.

The private diagnostic JSON retains stdout/stderr as exact hex bytes with sizes
and SHA-256 hashes, including non-UTF-8 data and nonzero CLI exits. Each command
has a 15-second invocation deadline, the existing cleanup allowance and 64 KiB
per-stream bound. A launcher error stops subsequent commands and marks that
capture incomplete; earlier original records remain. A final held-provider
identity/hash error also retains those records, explicitly marked unverified.
The example writes the diagnostic before returning failure for incomplete capture
or failed revalidation. Zero exit means a complete observation, not compatibility.

This report cannot establish production readiness, mint a lease or approve a
protocol. Catalog trust is the static inspection observation. Successful
provider-managed descendants follow the existing launcher's policy; this capture
does not claim global process cleanup or live session absence. Do not use its raw
list bytes as an admitted session inventory without the matching reviewed parser.

Native capture belongs on the selected validation worker, with exact-source
artifact hashes and retained original output. Keep raw diagnostics private. A new
version needs strict raw-response tests and fresh first-party exact-ID lifecycle
and interruption/recovery proof before application trials can be cited as tested
on that release. Historical 0.8.107.0 evidence keeps its original scope.

VM107's installed `0.8.114.0` completed all seven fixed read-only queries with
exit 0, empty stderr and unchanged held provider identity. The verb help
corroborates explicit `--id`, inline `--config` and `--raw` syntax; the actual
empty list uses `WindowsSandboxEnvironments`. Complete original stream bytes and
hashes were retained privately and independently reviewed. This supports testing
the shared adapter on that release. Start response/ID behavior, connection, exact
stop/absence, interruption and recovery still require fresh approved first-party
native controls; no application compatibility follows from these diagnostics.
