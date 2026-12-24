# Cloudflare provider

This builds the OpenTofu provider `cloudflare/cloudflare` from [Cloudflare's source](https://github.com/cloudflare/terraform-provider-cloudflare) and a small overlay. The overlay fixes two defects:

- The MCP Portal resource reads tool and prompt overrides back from the API.
- An imported Access service token starts with the same rotation counter as a new one.

Files:

- `upstream.lock` pins the upstream commit.
- `transform.go` edits the upstream syntax tree with `dave/dst`. It fails if an edit point is missing or ambiguous.
- `extensions/` holds the files that are added to upstream.

Check the overlay or build a binary:

```sh
go run . -check
go run . -version 0.1.0 -output "$PWD/terraform-provider-cloudflare"
```

`-source <path>` reads upstream from a local Git mirror. The pinned commit still applies.

To update upstream, change `commit` and `version` in `upstream.lock`, read the upstream diff and run the check.

It keeps the upstream address, so existing state needs no change. Consumers select it with `oci_mirror` from `ghcr.io/sphr2k/platform/terraform-provider-cloudflare`.

Upstream is licensed under Apache-2.0. The modified files keep that license.
