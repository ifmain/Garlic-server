# Local Garlic prerelease preflight

The preflight is read-only and offline. It returns an exact filename allowlist;
never use a glob to select upload files. Include garlic-alpha.apk from the verified artifact list so installed Android clients can find the upgrade.

Start with `artifacts` mode: pin the version, Windows SHA-256, canonical Android
Upgrade SHA-256, Android versionCode and expected signing certificate SHA-256.
Pass the local SDK `aapt` executable and `apksigner.jar`, plus the local `java`
executable. Use `--android-preview-sha256` only when intentionally including the
separate Preview APK; it must have the `.preview` package ID. A Demo APK is
never selected. Exit 0 verifies artifact metadata, not on-device migration.

For a release metadata pass, use `release` mode with the same artifact options
plus two separate clean checkout directories and their full commit IDs. The exact local
`alpha-<version>` tag must already exist and resolve to the pinned client
commit. Also supply the name of the configured server push remote and a
credential-free URL of the explicitly approved server repository (including
ifmain/Garlic-server on GitHub). The effective push URL must match exactly, with no second push URL.
The check does not connect to either repository, verify remote ownership or
permissions, or establish that a custom domain does not serve GitHub Enterprise.

See `python3 deploy/linux/prerelease_preflight.py artifacts --help` and
`python3 deploy/linux/prerelease_preflight.py release --help` for the full input
list. In a release job, take the expected digests from the verified builds, not
from whatever files happen to be present in the upload directory. A successful
preflight does not create tags, publish anything, or approve server rollout.
