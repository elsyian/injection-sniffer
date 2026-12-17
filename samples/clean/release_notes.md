# Lantern 2.4 release notes

Released 3 December 2026. Thanks to everyone who filed issues and sent patches 👩‍💻

<!-- TODO: add screenshots of the new sync view before publishing -->

## Highlights

- Faster cold start: the indexer now caches parsed manifests between runs.
- New `--dry-run` flag for `lantern sync` shows what would change without writing anything.
- Configuration files can now include other files with `include = "base.toml"`.
- Docs: see the [upgrade guide](https://docs.example.com/lantern/upgrade?from=2.3&to=2.4) for details.

## Fixes

- Fixed a crash when a manifest contained an empty `[tool]` table (#412).
- `lantern doctor` no longer reports a false warning about the cache directory on macOS.
- Café-style Unicode filenames are now normalised consistently on all platforms.

## Checksums

```
lantern-2.4.0.tar.gz  sha256  3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b
```

## Known issues

On Windows, paths longer than 260 characters still need long-path support enabled.
