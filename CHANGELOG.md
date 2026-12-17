# 1.7.2

* `ejson --version` now reports the installed version when ejson is built with `go install github.com/Shopify/ejson/cmd/ejson@<version>`. Previously those builds always printed `1.5.0`. Release binaries and the gem already reported the correct version.

# 1.7.1

* Security: release binaries are built with Go 1.27.5. This fixes the Go standard library advisories that `govulncheck -mode=binary` reports for 1.7.0, including GO-2026-7038 (CVE-2026-97050) in `encoding/json`.

# 1.7.0

* Add an opt-in v2 schema with hybrid post-quantum encryption. Generate a v2 keypair with `ejson keygen --pqc`; v1 remains the default.
* Add `ejson reencrypt` to rotate keys, migrate a file to v2, or compact v2 sessions.

# 1.6.2

* Publish the Ruby gem alongside the Go 1.27.4 and `golang.org/x/crypto` v0.59.0 binaries after bumping the release workflow's `.ruby-version` to 3.3.12 (#268).

# 1.6.1

* Security: release binaries are built with Go 1.27.4 and golang.org/x/crypto v0.59.0. This fixes the Go standard library and golang.org/x/crypto advisories that `govulncheck -mode=binary` reports for 1.6.0.

# 1.6.0

* Security: `ejson decrypt -o` now creates new output files with mode `0600`, further restricted by the process umask, instead of `0666` before umask (usually `0644`). Existing output files keep their permissions and ownership and are updated in place.
* Compatibility: callers that need newly created output to be readable by another user or group must first create the destination with the intended ownership and permissions. Existing permissive output files need separate review; upgrading does not tighten them.
* Output-file close errors are now reported instead of being ignored.
* Security: `ejson keygen -w` now creates private-key files with mode `0400` instead of `0440`, removing default group read access while keeping owner-read-only access. Existing key files are not changed.

# 1.5.5

* Maintenance release.

# 1.5.4

* Bumps golang.org/x/crypto from 0.17.0 to 0.31.0

# 1.5.0

* Bump Go version and update dependencies
* Build static binaries

# 1.3.2

* Bump Go version and update dependencies

# 1.3.1

* Fix rubygems build for arm64.

# 1.2.2

* Bump various dependencies and rebuild releases with a modern Go version

# 1.2.1

* Bugfix: 1.2.0 introduced an issue in informational output formatting (no obvious security impact).
  This release simply fixes that bug.

# 1.2.0

* Moves error output from `stdout` to `stderr`.
* Various development hygiene changes; should be no user impact.

# 1.1.0

* Add `--key-from-stdin` flag, where a private key, assumed to match the file's public key, is read
  directly from stdin instead of looking up a match in the keydir.
