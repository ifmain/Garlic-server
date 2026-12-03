# Active/standby process recovery for the account authority

GARLIC_AUTHORITY_STANDBY_DIR is optional and disabled by default. It leaves forwarding nodes unchanged. A second authority process pointing to the same current files does not listen, mint, or serve account requests while the old process has either ownership lock. Ownership survives service-loop shutdown and is only released at OS process exit. The promoted process keeps the same owner ID and increments its durable epoch. This is **not** a mechanism for replicating state or moving an address across hosts.

## Local configuration

1. Start with the existing live auth volume. The existing account file, infrastructure keyring, subscription registry SQLite database and coordinator authority identity must already be present. Move them offline as a single unit only if necessary, with the old process stopped; preserve user-session data, sibling device leases, registry WAL and SQLite one-time-use/revocation state. Never initialize blank copies for this purpose.
2. Use a single private, stable local ext-family, XFS or btrfs mount. Set GARLIC_AUTHORITY_STANDBY_DIR to that directory, and configure both processes with the same GARLIC_AUTH_FILE, GARLIC_INFRA_KEYS_FILE, GARLIC_SUBSCRIPTION_DB, role state path, and stable TLS GARLIC_PUBLIC_URL. The data and state paths are direct members of the directory, not symlinks. Do not configure GARLIC_ACCOUNT_AUTHORITY to a different node on these processes.
3. Start the processes with the same concrete bind address (a local smoke test) or put approved routing in front of the active host. The first promotion binds the file layout and public endpoint to the volume. A changed layout then fails closed. Never replace or delete the binding or lock files, remount underneath a live process, or use old binaries on the other host concurrently.

The mode rejects NFS, SMB, network filesystems and tmpfs rather than relying on unreliable file locks or unsafe SQLite WAL sharing. Operator CLI and snapshot tools must also use the same mounted disk and must not run on the standby host while that host lacks ownership.

## Cross-host prerequisite

Running the same configuration on two independent disks is split brain, not failover. For host-level HA, a storage/control plane must synchronously replicate the block volume, fence the prior host before the other can attach the volume writable, preserve acknowledged writes and provide a stable client address. Test loss of the active host, loss of the fencing/control plane, stale state, and recovery of the original host in that infrastructure before enabling production promotion. The Garlic process lock is an additional local protection; it cannot fence a different operating system with its own view of the volume. No configured live cross-host failover is implied here.

## Local test

Build garlic-server and garlic-auth, then run tests/authority_standby.py with Python 3 and OpenSSL on Linux. Use GARLIC_QA_BIN_DIR if the build outputs are not in target/debug and GARLIC_QA_FS_PARENT if the home directory is not on a supported filesystem. The test only binds loopback and generates temporary TLS and synthetic account/device keys; it can also run within a dedicated network namespace. It kills the original process, checks the next epoch on the same address, proves legacy Alias and a paired device still work, and verifies that a prior lease release, device revocation and consumed nonce remain rejected.

## Repository preflight and what is provisioned

For a local-process check, run tools/authority_preflight.py --scope local-process --role exit with the proposed environment loaded. It reads file metadata only. A success means the local file layout is suitable for running the same-volume process fixture; it does not prove replication, fencing, deployment, or routing.

Run tools/authority_preflight.py --scope cross-host --backend fenced-block for the proposed host-level deployment. It deliberately exits 2 until a provider-backed integration and test evidence exist. A declaration or a local mount check cannot verify that the old host can no longer write. The checker also identifies independent copies, network filesystems and object-storage snapshots as unsupported live backends.

The checked-in entry/exit templates describe a forwarding node with a configured account authority; they do not provision a second live owner, replicated block storage, or verified failover routing. The registry snapshot publishing script writes encrypted backups and presigned grants to object storage, protected by a local export lock. It does not synchronously mirror accounts, active leases and revocations as an operational authority or fence a previously active server. No provider-specific fenced backend is configured in the checked repository.
