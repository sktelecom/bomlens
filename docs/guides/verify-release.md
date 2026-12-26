---
description: Check that a BomLens release file or container image is the one the project built, with cosign, and read the SBOM that ships with the image.
---

# Verify a release

A tool that reports on supply chains should have a supply chain you can check. Every release is built by the project's own GitHub Actions workflows and signed with keyless [cosign](https://docs.sigstore.dev/quickstart/quickstart-cosign/) (Sigstore), so you can confirm that what you downloaded was built from this repository, without trusting a key that someone could hand you.

## Checking only that a download is complete

Compare the file with its line in the release's [`SHA256SUMS.txt`](https://github.com/sktelecom/bomlens/releases/latest/download/SHA256SUMS.txt): `sha256sum -c SHA256SUMS.txt --ignore-missing` on Linux, `shasum -a 256 -c SHA256SUMS.txt --ignore-missing` on macOS, or `(Get-FileHash <file> -Algorithm SHA256).Hash` in PowerShell.
This detects a damaged download only. It does not detect a forged release, since whoever replaces a file can replace the checksum file too; the cosign steps below check that.

The steps below need `cosign` v2 or later (v3 may print a warning; `Verified OK` is the result) and check the newest release. For an older one, set `VERSION` to its tag first (for example `VERSION=vX.Y.Z`); the commands keep a `VERSION` you set. In PowerShell, use the commented `$base` line.

## Release files (installers, CLI, source bundles)

One signature covers the checksum file, and the checksum file covers every asset, so you verify one file and then the checksums.

```bash
VERSION=${VERSION:-$(gh release view --repo sktelecom/bomlens --json tagName -q .tagName)}
gh release download "$VERSION" --repo sktelecom/bomlens \
  --pattern 'SHA256SUMS.txt*' --pattern 'BomLens-Setup.exe'

cosign verify-blob SHA256SUMS.txt \
  --signature SHA256SUMS.txt.sig \
  --certificate SHA256SUMS.txt.pem \
  --certificate-identity-regexp '^https://github\.com/(sktelecom|OWASP)/bomlens/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
# Verified OK

sha256sum -c SHA256SUMS.txt --ignore-missing   # macOS: shasum -a 256 -c SHA256SUMS.txt --ignore-missing
# BomLens-Setup.exe: OK
```

`Verified OK` means the checksum file was signed by a workflow of the BomLens repository: `sktelecom/bomlens`, or `OWASP/bomlens` for releases made after the repository moves to the OWASP organization. The `OK` line then says your file matches the checksum in it. The desktop installers are not code-signed yet (the first run shows a SmartScreen or Gatekeeper warning, see [first scan](../start/first-scan.md)); this check is how you confirm one is the project's build.

### On Windows

You need no `gh`, `sha256sum` or `jq` for this check. Download `cosign-windows-amd64` from the [cosign releases page](https://github.com/sigstore/cosign/releases/latest) into the folder you work in, rename it to `cosign.exe`, then run this in PowerShell. It downloads the installer and its checksum files, verifies the signature on the checksum file, and compares the installer's hash with the one listed.

```powershell
$base = "https://github.com/sktelecom/bomlens/releases/latest/download"
# an older release: $base = "https://github.com/sktelecom/bomlens/releases/download/<tag>"
foreach ($f in "SHA256SUMS.txt","SHA256SUMS.txt.sig","SHA256SUMS.txt.pem","BomLens-Setup.exe") {
  Invoke-WebRequest "$base/$f" -OutFile $f
}

.\cosign.exe verify-blob SHA256SUMS.txt `
  --signature SHA256SUMS.txt.sig `
  --certificate SHA256SUMS.txt.pem `
  --certificate-identity-regexp '^https://github\.com/(sktelecom|OWASP)/bomlens/' `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
# Verified OK

$want = ((Select-String -Path SHA256SUMS.txt -Pattern 'BomLens-Setup.exe').Line -split '\s+')[0]
$got = (Get-FileHash BomLens-Setup.exe -Algorithm SHA256).Hash
if ($want -ieq $got) { "OK: BomLens-Setup.exe matches" } else { "MISMATCH" }
```

If the last line prints `MISMATCH`, do not run the installer.

## Container image

The images are signed by digest, and each one carries its own SBOM as a signed attestation. Image tags drop the leading `v` of the release tag.

```bash
VERSION=${VERSION:-$(gh release view --repo sktelecom/bomlens --json tagName -q .tagName)}
cosign verify "ghcr.io/sktelecom/bomlens:${VERSION#v}" \
  --certificate-identity-regexp '^https://github\.com/(sktelecom|OWASP)/bomlens/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

To read the image's SBOM (CycloneDX) from the attestation:

```bash
cosign verify-attestation --type cyclonedx "ghcr.io/sktelecom/bomlens:${VERSION#v}" \
  --certificate-identity-regexp '^https://github\.com/(sktelecom|OWASP)/bomlens/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  | head -1 | jq -r '.payload | @base64d | fromjson | .predicate' > bomlens-image.cdx.json
```

The opt-in images (`bomlens-firmware`, `bomlens-aibom`, `bomlens-deep-cve`, `bomlens-deep-license`) are signed and carry their SBOM the same way. In the image reference, replace `ghcr.io/sktelecom/bomlens` with `ghcr.io/sktelecom/bomlens-firmware` (and so on); keep `--certificate-identity-regexp` as it is.

You can then run BomLens on its own image's SBOM: `bomlens.sh --analyze bomlens-image.cdx.json --project bomlens-image --version "${VERSION#v}"`.

## The project's own SBOM

Each release also attaches `bomlens-source-<tag>.cdx.json` (for example `bomlens-source-v1.19.0.cdx.json`), the SBOM of every manifest the repository ships (the desktop app's and the web UI's dependencies). It is covered by the same checksum file.

## What this does not tell you

A valid signature says who built the file, not that the code is free of defects. The scanner image is scanned by Trivy every night and the findings are public in the repository's Security tab, and the [limitations](../concepts/limitations.md) page lists what the tool does not do.
