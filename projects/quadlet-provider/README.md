# Quadlet provider

This builds the OpenTofu provider `sphr2k/quadlet` from [savely-krasovsky/quadlet](https://github.com/savely-krasovsky/terraform-provider-quadlet) and a small overlay. The [specification](https://github.com/sphr2k/architecture/blob/main/docs/specs/quadlet-provider.md) describes what the overlay changes and why.

- `upstream.lock` pins the upstream commit.
- `transform.go` edits the upstream syntax tree with `dave/dst`. It fails if an edit point is missing or ambiguous.
- `extensions/` holds the files that are added to upstream.

Check the overlay with the upstream tests and ours, or build a binary:

```sh
go run . -check
go run . -version 0.1.0 -output "$PWD/terraform-provider-quadlet"
```

`-source <path>` reads upstream from a local Git mirror. The pinned commit still applies.

To update upstream, change `commit` and `version` in `upstream.lock`, read the upstream diff and run the check. The provider has root access to the host.

Upstream is licensed under MPL-2.0. The modified files keep that license.
