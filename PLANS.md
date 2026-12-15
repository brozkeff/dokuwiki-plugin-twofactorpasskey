# Passkey development

- [x] Verify enrollment and login in Firefox with a physical GoTrust Idem Key
  (USB-A) that already had a PIN set.
- [ ] Test YubiKey devices, Windows Hello, Apple platform authenticators
  and passkey sync across devices.
- [ ] Add ES384 ahead of ES256 after implementing and testing COSE key
  validation, signature verification and mixed-algorithm accounts.
- [ ] Test standardized post-quantum signatures when browsers, authenticators
  and the verifier support them. Offer tested suites before ES384 and ES256.
- [ ] Repeat concurrent password-reset testing on DokuWiki releases after Mort.
- [x] Document private vulnerability reporting and supported releases in
  [SECURITY.md](SECURITY.md).
- [ ] Decide how often to review dependencies before a wider release.
- [x] Complete the security audit and record its outcome in
  [CHANGELOG.md](CHANGELOG.md) before publishing `v0.2.0`.
- [ ] Replace the commit feed in the
  [DokuWiki plugin page source](docs/plugin-twofactorpasskey.txt) with entries
  from [CHANGELOG.md](CHANGELOG.md). Check whether the page can embed the
  Markdown directly. If it cannot, check whether dokuwiki.org's RSS renderer
  can display a structured Atom feed of release entries. If it can, add a
  script to regenerate the feed on releases and changelog updates and embed
  it on the plugin page.

## GitHub Actions

- [ ] Add a workflow for pushes and pull requests that checks PHP syntax and
  the release metadata dates, installs locked production dependencies, builds
  the release archive and verifies its contents and checksum.
- [ ] Validate the generated SPDX SBOM in CI.
- [ ] Provision a compatible DokuWiki test checkout and pinned versions of the
  required plugins, then run the plugin PHPUnit groups in CI.
- [ ] Provision the browser test fixture, web server and Chromium, then run
  the supported automated WebAuthn browser tests in CI.
- [ ] Evaluate building release assets from an annotated tag in CI, while
  retaining an explicit publication step and the stable asset filename.

## CRA SBOM follow-up

The `v0.2.0` candidate's SPDX 2.3 SBOM met **8 of 20** checks against BSI
TR-03183-2 v2.1.0. The checker skipped several field mappings because that
profile excludes SPDX 2.x. [sbomify checker](https://sbomify.com/tools/sbom-checker/)
· [BSI technical guideline](https://bsi.bund.de/dok/TR-03183-en)

The CRA's SBOM baseline is a commonly used machine-readable format covering
at least top-level dependencies. The score covers only the BSI profile.
[CRA Annex I, Part II, point 1](https://eur-lex.europa.eu/legal-content/EN/TXT/PDF/?uri=CELEX%3A32024R2847#page=68)

- [ ] Generate SPDX 3.0.1+ or CycloneDX 1.6+ JSON or XML and rerun the checker.
- [ ] Add email or URL contacts for the SBOM creator and component creators.
  The checker flagged seven components for missing creator contacts.
- [ ] Verify component filenames, distribution license expressions, SHA-512
  hashes for deployable files, and executable, archive, and structured flags.
- [ ] Add purl or CPE identifiers and source URLs where available. The checker
  flagged seven components for each of these fields.
- [ ] Consider signing or attesting the release SBOM in CI. BSI recommends
  signing, and the browser checker could not verify a separate signature.
