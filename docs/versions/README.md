# Released documentation snapshots

These authored Markdown snapshots supply the English and Italian portal content
for Foundation 0.17.0, 0.18.0, 0.19.0, 0.20.0, 0.21.0, 0.21.1, 0.21.2, 0.21.3, 0.21.4, 0.22.0, 0.22.1, 0.23.0, 0.24.0 and 0.25.0. Each snapshot documents its package
releases. Each directory has its own actual release content and API inventory;
older versions must never fall back to the current version's capabilities.

English sources originated in the official versioned release documentation
archives. The 0.19.0 snapshots also include the reviewed integration tutorials
published after the package release. Editorial updates correct stale baseline
labels, CLI language fences and mixed proposal/implementation statuses. Released
reauthentication and sending are documented as released. Generic typed-action
enforcement remains a proposal in `../engineering/action-confirmation-proposal.md`;
incoming Graph/IMAP adapters remain explicitly outside the supplied reading ports.

| Original GitHub release archive | SHA-256 |
| --- | --- |
| foundation-documentation-0.17.0.zip | 34cb2699244f359808f357c721ab03cf0559a67cfe1c03f8150e642e90f326fa |
| foundation-documentation-0.18.0.zip | 2c39c807073248c8831b27849e3544bbe8bccbe49b26a493ce94fe5e486f644a |
| foundation-documentation-0.19.0.zip | 4c0a7ff428de56a217a715a774dd2782901ac6e776397f0a532ac895f79f1dad |
| foundation-documentation-0.20.0.zip | 48e036b1031a018e08ba0b91e6ed1e5b461d708acde445af68a3a0a92d6ed3a7 |
| foundation-documentation-0.21.0.zip | 9c11e3d5c0252dba22b1796b35724de9b86434381587d31976c9ca2394c93333 |
| foundation-documentation-0.21.1.zip | 82a2a6a0eb7aa946b5e5b2be4e1b82fb2a27611be0053b60a36a095ba57623c2 |
| foundation-documentation-0.21.2.zip | ac883187d2be4b87b5701cfec8cba272f6e8a8d4c3e889bf087f1728dbe97ed1 |
| foundation-documentation-0.21.3.zip | a875bcc99ae13d2f10e18b69f85d4fd37144ee6e57bacffd54a72eeec9055db0 |
| foundation-documentation-0.21.4.zip | ab4110cfe1fc90432204ff73d7b060c922019659750cacf26f2774803c7fac32 |
| foundation-documentation-0.22.0.zip | ce952e5739fb2debb42b4a914e5e0145586740f3e34c1a4396bbe311b8069540 |
| foundation-documentation-0.22.1.zip | 2c1a60b477536702aa8a811a8aa359a5d0bb15bf6351ff12f28f30325311d61b |
| foundation-documentation-0.23.0.zip | 1d0e86090bb2f83ee1518bfc0456b32877e9968c84fa51646200319e82d8cff8 |
| foundation-documentation-0.24.0.zip | e5e22442612ce202b9f75dc05d7fe23b54a44b75c187a375096d1f1f924cbdb4 |
| foundation-documentation-0.25.0.zip | 0d284f61fed2c05a5630f40e6e24f5f5f2ac9bb20dffedaa05069792e7a2f2e1 |

Download originals from their matching `v<version>` GitHub release. Preserve their
bytes and hashes. The private `the documentation portal` publisher prepares editorial
bundles using `scripts/prepare-foundation.mjs`, then imports the English and
Italian outputs. It reads public API metadata from the verified release bundle,
never from unrelated development assemblies. Configurable OIDC scopes and optional
profile APIs first ship in 0.20.0 and must not appear as available in 0.19.0.
Generic runtime OIDC/OAuth drivers first ship in 0.21.0 and must not appear as
available in 0.20.0. The release archive is built from the verified export;
its file inventory must match the exact release CI artifact before publication.

Each `en/pages.json` selects that version's public authored pages and metadata.
Every Italian page has a matching Markdown file and metadata JSON with translated
title, summary and group. Keep heading structure and executable code aligned with
the corresponding English version. The publisher checks both, resolves localized
heading links, regenerates hashes/search/agent indexes and leaves API identifiers
and signatures intact. API prose translations live in `../translations/it`.

When updating documentation, edit the current canonical guide and its appropriate
released snapshots explicitly. Do not copy newer API explanations into historical
versions. Keep the original release archive separate from editorial bundles and
retain previous public downloads under their catalog digest when replacing them.
Run the publisher's tests, complete portal check/build and local-link verification
before manual publication at `https://docs.fabricators.dev`.
