# SBOM Viewer (CycloneDX, SPDX) for VS Code

Open CycloneDX and SPDX Software Bill of Materials files right in the editor without scrolling through thousands of lines of raw JSON. Release SBOMs mix direct packages, transitive dependencies, SPDX license expressions and SHA-256 digests where a stray GPL package, an unpinned version or a missing hash is easy to miss. This extension parses SBOM files locally in plain JavaScript with no cloud calls and no external CLI.

![SBOM Viewer showing CycloneDX components, license breakdown, dependency tree and missing-hash findings](images/screenshot.png)

## What it opens

- CycloneDX JSON files (`*.cdx.json`, `bom.json`, `sbom.json`, `*.sbom.json`) across spec versions 1.3 to 1.6.
- SPDX JSON files (`*.spdx.json`, `sbom.json`, `*.sbom.json`) across spec versions 2.2 and 2.3.
- Any open JSON file via the Command Palette or Explorer context menu (Open in SBOM Viewer (CycloneDX, SPDX)).
- Nothing to install, no external binary, nothing uploaded.

## The free part

- Component explorer: browse packages with name, version, type, PURL, license category, hash count and direct dependency count.
- PURL and package search: filter by package name, PURL, version, license or risk status (`copyleft`, `unknown license`, `missing hash`, `unpinned`).
- Dependency tree: inspect `dependsOn` links from CycloneDX `dependencies` and `DEPENDS_ON` edges from SPDX `relationships`.
- License breakdown: counts packages by SPDX license ID and flags strong copyleft (`GPL`, `AGPL`, `SSPL`), weak copyleft (`LGPL`, `MPL`) and unknown or `NOASSERTION` licenses.
- Supply-chain checks: flags missing cryptographic hashes, unpinned or wildcard versions (`latest`, `*`, `^`, `~`) and missing PURLs.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown license-compliance and supply-chain risk audit across one SBOM file or a folder, compare two SBOM files in Markdown with added, removed, upgraded and license-changed components, or export a CSV component inventory and Markdown license summary locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Checking whether a 400-package `bom.json` picked up a GPL dependency or dropped a SHA-256 checksum takes slow manual grepping in raw JSON. A local viewer puts the component table, license summary, dependency graph and supply-chain checks on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-sbom-viewer/](https://vscode.zovo.one/extensions/zovo-sbom-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
