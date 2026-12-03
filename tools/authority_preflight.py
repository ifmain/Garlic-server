"""Read-only, offline Garlic authority deployment gate. Never starts a service."""
import argparse
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from urllib.parse import urlsplit


LOCAL_FILESYSTEMS = frozenset({"ext2", "ext3", "ext4", "xfs", "btrfs"})
SCOPE_LOCAL = "local-process"


def filesystem_for(root):
    try:
        # Arguments are fixed except for a canonical directory, never a command
        # or mount source. Report only known filesystem type names.
        result = subprocess.run(
            ["findmnt", "--noheadings", "--raw", "--output", "FSTYPE", "--target", str(root)],
            check=True, capture_output=True, text=True, timeout=5,
        )
        return result.stdout.strip()
    except (OSError, UnicodeError, subprocess.SubprocessError):
        return None


def origin(value):
    try:
        parts = urlsplit(value)
        if (
            parts.scheme != "https"
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.path not in ("", "/")
            or parts.query
            or parts.fragment
            or any(ord(char) <= 32 or ord(char) == 127 for char in value)
        ):
            return None
        return parts.hostname.lower(), parts.port if parts.port is not None else 443
    except ValueError:
        return None


def check_local(env, role, filesystem=filesystem_for):
    errors = []
    root = env.get("GARLIC_AUTHORITY_STANDBY_DIR")
    if not root:
        return ["standby_dir_missing"]
    try:
        root = Path(root)
        if not root.is_absolute():
            return ["standby_dir_not_absolute"]
        root = root.resolve(strict=True)
        metadata = root.stat()
        if not stat.S_ISDIR(metadata.st_mode):
            return ["standby_dir_not_directory"]
    except (OSError, ValueError):
        return ["standby_dir_unavailable"]

    volume_type = filesystem(root)
    if volume_type is None:
        errors.append("filesystem_type_unverified")
    elif volume_type not in LOCAL_FILESYSTEMS:
        errors.append("filesystem_not_supported")

    public_value = env.get("GARLIC_PUBLIC_URL") or env.get("GARLIC_DNS_URL") or ""
    public = origin(public_value)
    remote = env.get("GARLIC_ACCOUNT_AUTHORITY")
    if not public:
        errors.append("stable_https_origin_missing_or_invalid")
    if remote and (not public or remote.rstrip("/") != public_value.rstrip("/")):
        errors.append("forwarding_node_not_authority")

    state_value = env.get("GARLIC_STATE_FILE")
    account_value = env.get("GARLIC_AUTH_FILE")
    if role == "exit":
        state_value = env.get("GARLIC_STORAGE_STATE_FILE") or state_value
        if not state_value and account_value:
            state_value = str(Path(account_value).with_suffix(".storage.json"))
    fields = {
        "state": state_value,
        "accounts": account_value,
        "keyring": env.get("GARLIC_INFRA_KEYS_FILE"),
        "registry": env.get("GARLIC_SUBSCRIPTION_DB"),
    }
    paths = {}
    for label, value in fields.items():
        if not value:
            errors.append(f"{label}_path_missing")
        else:
            paths[label] = Path(value)
    if "state" in paths:
        paths["issuer"] = paths["state"].with_suffix(".authority.json")
        paths["state_lock"] = paths["state"].with_suffix(".authority.lock")
    if "accounts" in paths:
        paths["leases"] = paths["accounts"].with_suffix(".devices.json")
    if "registry" in paths:
        for suffix in ("-wal", "-shm", "-journal"):
            paths[f"registry{suffix}"] = Path(str(paths["registry"]) + suffix)
    paths["volume_lock"] = root / ".garlic-authority-active.lock"
    paths["volume_binding"] = root / ".garlic-authority-volume.json"
    if len({path.name for path in paths.values()}) != len(paths):
        errors.append("duplicated_state_filenames")
    required = {"accounts", "keyring", "registry", "issuer"}
    for label, path in paths.items():
        try:
            if not path.is_absolute() or path.parent.resolve(strict=True) != root:
                errors.append(f"{label}_outside_standby_dir")
                continue
            entry = path.lstat()  # do not follow a symlink to private state
            if (not stat.S_ISREG(entry.st_mode)
                    or entry.st_nlink != 1
                    or entry.st_dev != metadata.st_dev):
                errors.append(f"{label}_not_regular_same_volume_file")
        except FileNotFoundError:
            if label in required:
                errors.append(f"{label}_file_missing")
        except (OSError, ValueError):
            errors.append(f"{label}_file_unavailable")
    return errors


def decision(scope, backend, env, role, filesystem=filesystem_for):
    if scope == SCOPE_LOCAL:
        failures = check_local(env, role, filesystem)
        return {
            "scope": scope,
            "result": "blocked" if failures else "local_prerequisites_only",
            "checks": failures,
            "authorizes_production": False,
        }
    # Neither a claim in a configuration file nor a local lock can verify that
    # a different host has been excluded from writing original auth state.
    # This checkout has no provider-backed fence/attach verification adapter.
    notes = []
    if backend != "fenced-block":
        notes.append({
            "undeclared": "fenced_backend_missing",
            "independent-copies": "independent_copies_are_not_failover",
            "object-snapshot": "snapshots_are_not_live_authority",
            "network-filesystem": "shared_network_filesystem_not_supported",
        }[backend])
    notes.extend((
        "provider_fencing_adapter_missing",
        "synchronous_durable_replication_not_verified",
        "old_host_exclusion_and_exclusive_attachment_not_verified",
        "stable_tls_routing_after_host_failure_not_verified",
        "cross_host_revocation_and_recovery_test_missing",
    ))
    return {
        "scope": scope, "result": "blocked", "checks": notes,
        "authorizes_production": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", required=True, choices=(SCOPE_LOCAL, "cross-host"))
    parser.add_argument("--role", choices=("coordinator", "exit"), default="exit")
    parser.add_argument("--backend", default="undeclared", choices=(
        "undeclared", "independent-copies", "object-snapshot",
        "network-filesystem", "fenced-block",
    ))
    options = parser.parse_args()
    report = decision(options.scope, options.backend, os.environ, options.role)
    print(json.dumps(report, sort_keys=True))
    return 2 if report["result"] == "blocked" else 0


if __name__ == "__main__":
    sys.exit(main())
