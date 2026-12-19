# Forge

Source imported with history from `sphr2k/forge` at
`e7f6bac455c54aef6272f5bb66ce55fd508f3ddc`. The Go module path remains
unchanged during the source transition. Platform CI builds a separate Forge
candidate; publication and evidence on protected main must be verified before
adoption. GitLab remains the independent production release and policy
authority; the existing Forge source and release path remain in place until
the new release and rollback are verified.

Forge authorizes OCI proxy operations and exchanges verified OIDC workload
identities for scoped GitHub installation tokens, Cloudflare account tokens,
temporary R2 credentials and read-only Doppler service tokens.

See the [configuration contract](config/forge/README.md) for policy validation
and example requests. Keep deployment policies and credentials private.

Run `mise run check` to test and lint. The pinned sphr2k/ci workflow uses ko
to publish signed candidate images for Linux amd64 and arm64. Deployment
approval remains independent of image publication.

After building `bin/forge`, run `uv run --with cryptography python test/forge/smoke.py`
for isolated HTTP tests against a local registry fixture.
