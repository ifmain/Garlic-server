# Managed per-device SSH reserve policy

Managed grants default to deny. Each active device/exit pair needs its own
operator-approved list of one to eight exact canonical IP:port endpoints.
The issuer does **not** infer policy from existing forwarding routes, DNS,
peer exports, an SSH client-specified destination, or another device.
Local/private/link-local/multicast and wildcard targets are refused. IPv6
targets use brackets. Only these exact numeric endpoints are available;
this managed grant is not a general web or SSH proxy. The operator must
verify that each listed endpoint is a known service, not a generic relay.

For a future authorized deployment on the **live authority**:

1. `registry-ssh set-targets DB INSTALLATION_HEX EXIT IP:PORT...` replaces
   the target list for that device/exit only and invalidates any pending
   enrollment for its old scope. It does not create an SSH assignment.
2. Keep the existing dual-key enrollment using `issue-enrollment` and
   `redeem-enrollment`; the operator-only `assign` path also requires scope.
3. Use `registry-ssh sshd-match DB EXIT MANAGED_ACCOUNT KEY_READER_ACCOUNT
   /ABSOLUTE/PATH/registry-ssh` to review the dedicated-account OpenSSH
   block. Use a distinct non-root `garlic-ssh-managed...` login; do not
   reuse a legacy/manual reserve account. Place the block after global
   declarations, before any overlapping Match. The provider executable
   must be root-owned and not writable by the reader/login; its separate
   reader must have read-only access to the live, private registry. Do
   not install this against an independently copied/replayed database or
   enable a fallback when live authorization is unavailable.
4. Check the effective OpenSSH configuration for the managed account and
   independently confirm that the manual account is unchanged. Before
   rollout, exercise a real isolated OpenSSH login and one allowed target;
   verify a disallowed destination, remote listener, shell, password and
   alternate username all fail. Drain any previously authenticated
   managed sessions before first activation so a reused older SSH master
   cannot retain its pre-policy scope. Do not attach exported key lines
   to a general-purpose sshd account. Key-level `permitopen` authorizes only
   local direct-tcpip targets; the dedicated Match block is what forbids
   remote and Unix-socket forwarding, session channels and alternate auth.

The old unscoped `authorized-keys DB EXIT` invocation emits nothing and
fails. The dedicated Match supplies the expected and actual account as
separate arguments. Missing policy emits no keys even if a legacy managed
assignment is still recorded. No manual authentication file or policy
is read or changed by this program. A broken policy fails closed.

`registry-ssh revoke DB INSTALLATION_HEX EXIT` atomically removes the
matching pending enrollment, assignment and target approval. Other
devices and exits are untouched. A device revoked in the base registry
also stops appearing in authorized key output. OpenSSH evaluates these
rules at new authentication; it will **not** revoke an already
authenticated TCP connection, nor update the old scope on a reused SSH
master. Immediate active-session termination needs a separately owned
managed listener/session lifecycle; do not promise instant disconnect.

Local proof:
- The registry's offline bin tests cover policy syntax/default denial,
  approved vs different endpoints, tight account scope and revocation.
- Run `tests/link_lab/managed_ssh_scope.py REGISTRY_SSH CLIENT_TEST_BIN`
  only in a namespace with loopback and synthetic devices. It consumes
  actual registry output in the test-only Rust SSH listener and verifies
  SSH echo, denial of neighboring endpoints, rejection of new login
  after revoke, and the unchanged sibling grant. It never dials one
  of the listed destination addresses.
- That fixture does not validate the system OpenSSH parser/Match block
  or live-session termination. A real isolated OpenSSH server and an
  explicitly approved exit/account/target inventory remain prerequisites.

## Optional authoritative HTTPS enrollment API

It is off unless the local, native-TLS authority is configured with a
root-controlled, absolute `GARLIC_SSH_RESERVE_PROFILE` JSON file and the
already existing live `GARLIC_SUBSCRIPTION_DB`. The public profile has
exact fields: `exit` (fixed configured ID), `address` (canonical
`ssh://host:port` with explicit port and no credentials), `user` (the
dedicated manage-only login), and `host_fingerprint` (OpenSSH
`SHA256:` plus unpadded standard base64). It contains no credentials.
Forwarding nodes reject these routes instead of using a registry copy.
The API only emits public metadata; it never dials the SSH endpoint or
changes managed/manual route ordering. Give the file real metadata only
after validating the approved exit's live key and managed ownership.

- `POST /v1/reserve/ssh/issue` with the authenticated account's existing
  Bearer session and `{"installation_key":"…"}`. It returns `nonce`,
  operator-selected `exit` and `expires_in:120`. Caller cannot supply
  an exit, destination, or host identity. The installation must be an
  active paired device of this account with explicit targets at the exit.
- `POST /v1/reserve/ssh/redeem` with the same account's Bearer, and
  `installation_key`, `ssh_public_key`, `nonce`,
  `installation_signature` and `ssh_signature`. The existing transcript
  is `b"garlic:managed-ssh-enrollment:v1\0" || installation_key[32]
  || ssh_public_key[32] || nonce[32] || exit_utf8`. Both distinct Ed25519
  keys sign this exact transcript. All binary fields on the wire use
  unpadded base64url. The response is `exit`, `address`, `user`,
  `host_fingerprint` and `identity_fingerprint`. It has no private key,
  password, or target list. Both endpoints set `Cache-Control: no-store`
  on success. Redemption is single-use and rechecks active ownership and
  operator-approved scope atomically.

Local test: run the exact TLS integration fixture
`tests/link_lab/http_reserve_loopback.py GARLIC_SERVER GARLIC_AUTH` in a
network namespace with only loopback and set
`GARLIC_TEST_SSH_ENROLLMENT_CLI` to the matching local `registry-ssh`
binary. It verifies valid issue/dual proof, exact public metadata,
wrong owner/exit/key, replay, and device revocation. It does not prove
the advertised real SSH host or install an OpenSSH account.
