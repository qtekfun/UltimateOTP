# Issuer icon pack

The codes list shows the logo of the service next to every account. The app carries **5,213 logos**, 1,839 of them
with their own colours (`android/app/src/main/resources/issuer-icons/`, about 2.7 MB compressed).

| Source | What | Licence |
|---|---|---|
| [Simple Icons](https://github.com/simple-icons/simple-icons), npm package 16.42.0 | one shape, tinted by the app | CC0 1.0 |
| [2fa.directory](https://github.com/2factorauth/twofactorauth), commit `04cbdd2a85a47086890b6f939be5d3042ca4a822` | the sites with two-factor login, in colour | MIT |

Simple Icons has the logo when both have it. The marks belong to their owners. They are used only to identify a
service, never to suggest endorsement.

**Licences.** UltimateOTP is sold, so a logo only goes in if its licence allows selling and changing it. Simple Icons notes
the licence of some logos apart: the builder has the list of accepted ones (`LICENCES`) and leaves the rest out, also
when they come from 2fa.directory (98 brands, Debian, Fedora, Jenkins and Keycloak among them). The icons of Ente Auth
are AGPL and are not used. The texts that the licences ask for are in `credits.txt`, and in the app in Settings, About.

**Format.** `index.txt` has a line for each logo: key, name, colour of the tile, kind (`m` one shape, `c` colour) and other
names and domains. `N.txt` has the drawings of 48 logos, one on each line, read only when one of them is shown:
- `m`: an SVG path in a 24 x 24 box.
- `c`: shapes in a 96 x 96 box, separated by `;`, each `paint:rule:path`. The paint is `rrggbb[aa]` or a gradient; the rule is
  `n` or `e` (fill, non-zero or even-odd) or the width, cap and join of a line. `IconVector.kt` reads it.

The builder draws every logo again from what it wrote and compares it with the original; those that differ stay out (35).

## How an account finds its icon

`ui/icons/IssuerIcons.kt` (plain Kotlin, unit-tested in `IssuerIconsTest`):

1. The item's own `icon`: a logo or an image chosen in the edit screen ("Change icon"). An image is cropped to a
   square, reduced to 128 x 128 WebP (6 KiB at most) and kept inside the encrypted entry, so it syncs and is
   exported with it. The app never downloads icons. Code: `CustomIcon.kt`, `IconPicker.kt`.
2. The issuer, then the label's prefix (`GitHub:me@example.org`).
3. Names are reduced to lowercase letters and digits after dropping company suffixes
   (`Inc.`, `LLC`, `GmbH`...), so `Github`, `github.com`, `GitHub Inc.` and `accounts.github.com` match.
   Domains are matched whole first (`aws.amazon.com`), then by the service label (`gitlab.mycompany.com` is GitLab).
   Only the best known services (`WELL_KNOWN`) match by the first word of a longer name or by a subdomain: with
   thousands of logos, `Target Practice Club` would get the logo of a shop.
4. An alias table covers renamed or differently spelled brands (`Twitter` is X, `Meta` is Facebook...).
5. A few brands have no logo with a good licence (Microsoft, Oracle, IBM, Ledger...).
   They get a letter on the brand colour, not their mark.
6. Anything else: a letter on one of 12 colours chosen by an FNV-1a hash of the name, so the colour is
   the same on every device and run.

The files are Java resources read by absolute path, so R8 and resource shrinking keep them as they are.

## Updating the pack

It needs Python with Pillow and NumPy, and `usvg` and `resvg` (https://github.com/linebender/resvg) in the `PATH`.

```sh
mkdir icons && cd icons
npm pack simple-icons@16.42.0 && tar xzf simple-icons-*.tgz
git clone https://github.com/2factorauth/twofactorauth
cd .. && python3 tools/icons/build_icon_pack.py icons/package icons/twofactorauth android/app
```

If people spell a name differently, add the squashed spelling to `ALIASES` in `IssuerIcons.kt`. `IssuerIconsTest` reads
every logo of the pack.
