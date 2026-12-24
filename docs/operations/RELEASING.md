# Checks and Releases

What runs on every pull request, and how a version is published.

---

## Automated checks

`.github/workflows/ci.yml` runs these on pull requests and on `main`:

| Job | Does |
| --- | --- |
| `test` | `go mod tidy` check, `go vet`, all tests with the race detector, `govulncheck` |
| `lint` | `golangci-lint` |
| `integration` | The mail code against real Dovecot and Stalwart servers in Docker |
| `fuzz` | 45 seconds each for message IDs, HTML and MIME parsing |
| `package` | Builds the packages and tests them with `packaging/test.sh`; checks the PHP plugin's syntax and which addresses it accepts |

## Publishing

1. Merge to `main` and wait for the checks.
2. Tag and push: `git tag -a v1.2.3 -m v1.2.3 && git push origin v1.2.3`. A tag such as `v1.2.3-rc.1` becomes a pre-release.
3. The Release workflow runs the tests again and publishes with GoReleaser.
4. [Check the download](SETUP.md#checking-a-download), then install it on a test server first.

A release contains archives for Linux and macOS, `.deb` and `.rpm` packages, the SnappyMail plugin, an SBOM for each archive, signed checksums, and an image at `ghcr.io/juliowriter/mailserver-mcp`.

## Upgrading a server

Installing a newer package restarts the service if it was running. Migrations run at start, and an older version can't open the database afterwards. Make a [backup](SETUP.md) first if you may need to go back.
