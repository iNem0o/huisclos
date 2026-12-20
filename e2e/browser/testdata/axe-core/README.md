# axe-core (vendored, test only)

Accessibility engine injected by `e2e/browser/a11y_test.go` into the portal
pages in browser tests. It is embedded in the test
binary only, never in a product image, and never downloaded at run time.

| Field | Value |
| --- | --- |
| Version | 4.14.0 (published 2026-10-05) |
| Source | `https://registry.npmjs.org/axe-core/-/axe-core-4.14.0.tgz` |
| Tarball integrity (npm registry) | `sha512-9WTZxEjsZ7b13TH8JPmbV2z8CHbl80/2hm3XPEG4JgNdQLK81IBRXmSxHfMAOkSqQeRxT/0dwNDz2GOm3zzpcQ==` |
| `axe.min.js` SHA-256 | `20c09fe157a8a34a30e241aaa1fcdade657734f08ab379ecfbeb7d45cc46e878` |
| Licence | MPL-2.0 (`LICENSE`, unmodified) |

`axe.min.js` and `LICENSE` are copied unmodified from `package/` in that
tarball. The test refuses to run if the embedded file's SHA-256 or the
version reported by `axe.version` differ from the constants in
`a11y_test.go`.

Update: download the new tarball, compare its SHA-512 with the `integrity`
field of `https://registry.npmjs.org/axe-core/<version>`, copy the two files,
then update this table and the two constants together. Not tracked by
`maint versions discover`: check the upstream release notes by hand.
