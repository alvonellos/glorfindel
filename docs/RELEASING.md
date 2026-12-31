# Releasing a version

1. In a pull request, raise `version` in the top `Cargo.toml`, run `cargo metadata`
   to update `Cargo.lock`, and rename **Unreleased** in `CHANGELOG.md` to
   `## [0.1.0] - 2027-01-31`, with an empty Unreleased section above it.
2. After it merges, start the **Release** workflow on `main` under Actions.

The workflow refuses a version that was already released or has no changelog entry.
It builds for Windows, Linux and both kinds of Mac, adds `SHA256SUMS` and an
attestation of the exact commit, then creates the tag and the GitHub release.

While versions start with 0, raise the second number for changes to stored data or
commands, and the third for everything else.

## Code signing

Without signing, Windows and macOS warn people about the downloads. Signing starts
by itself once these are set under Settings, Secrets and variables, Actions.

| System | What to get | What to set |
|---|---|---|
| Windows, free | [SignPath Foundation](https://signpath.org/terms) signs open-source projects at no cost. It allows malware detection, and wants a person to approve each release. Not wired in yet: it needs an accepted application first. | |
| Windows, paid | [Azure Artifact Signing](https://azure.microsoft.com/en-us/pricing/details/artifact-signing/), a monthly subscription | Variables `AZURE_SIGNING_ACCOUNT`, `AZURE_SIGNING_ENDPOINT`, `AZURE_SIGNING_PROFILE`, `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID` |
| macOS | [Apple Developer Program](https://developer.apple.com/support/developer-id), a yearly membership; Apple offers no free way | Variables `APPLE_SIGNING_IDENTITY`, `APPLE_TEAM_ID`; secrets `APPLE_CERTIFICATE_P12_BASE64`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_ID`, `APPLE_APP_PASSWORD` |
| Linux | Nothing. Checksums and the attestation are what people check there. | |
