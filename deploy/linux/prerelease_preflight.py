"""Read-only local preflight and exact upload allowlist for Garlic alpha binaries."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import urllib.parse
import zipfile


class PreflightError(ValueError):
    pass


def release_version(value):
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}", value):
        raise argparse.ArgumentTypeError("expected a release version such as 0.9.24")
    return value


def version_code(value):
    if not re.fullmatch(r"[1-9][0-9]{0,9}", value) or int(value) > 2_100_000_000:
        raise argparse.ArgumentTypeError("expected an Android versionCode between 1 and 2100000000")
    return value


def sha256_value(value):
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise argparse.ArgumentTypeError("expected a 64-digit SHA-256")
    return value.lower()


def revision_value(value):
    if not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", value):
        raise argparse.ArgumentTypeError("expected a full lowercase Git commit ID")
    return value


def run_local(label, args, timeout=30):
    try:
        return subprocess.check_output(
            [str(x) for x in args], stderr=subprocess.PIPE, timeout=timeout
        ).decode("utf-8", errors="replace")
    except (OSError, subprocess.SubprocessError) as error:
        # Never output the argv nor raw stderr: Git may include local remote auth data.
        raise PreflightError(f"{label} failed; inspect the local tool or checkout") from error


def git(root, label, *args):
    return run_local(label, ["git", "--no-optional-locks", "-C", root, *args])


def require_clean(root, revision, role):
    head = git(root, f"{role} source revision check", "rev-parse", "--verify", "HEAD^{commit}").strip()
    if head != revision:
        raise PreflightError(f"{role} checkout does not match the pinned revision")
    if git(root, f"{role} working-copy check", "status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=none"):
        raise PreflightError(f"{role} checkout is not clean")


def require_separate_checkouts(client_root, server_root):
    def common(root, role):
        reply = git(root, f"{role} Git directory check", "rev-parse", "--path-format=absolute", "--git-common-dir").strip()
        if not reply or not Path(reply).is_absolute():
            raise PreflightError(f"{role} checkout did not identify an absolute Git directory")
        return Path(reply).resolve()
    if common(client_root, "client") == common(server_root, "server"):
        raise PreflightError("client and server must use separate Git repositories")


def check_tag(root, revision, tag, version):
    if tag != f"alpha-{version}":
        raise PreflightError("the release tag must match the pinned alpha version")
    ref = f"refs/tags/{tag}"
    tagged = git(root, "local client tag check", "rev-parse", "--verify", f"{ref}^{{commit}}").strip()
    if tagged != revision:
        raise PreflightError("the local client tag does not identify the pinned client revision")
    kind = git(root, "local client tag type check", "cat-file", "-t", ref).strip()
    if kind not in {"tag", "commit"}:
        raise PreflightError("unsupported local client tag object")
    return {"name": tag, "annotated": kind == "tag"}


def approved_remote_key(url):
    # No arbitrary Git transport helpers, credentials, query strings, or encoded separators.
    if not re.fullmatch(r"[!-~]{1,2048}", url) or any(c in url for c in ("%", "\\", "?", "#")):
        raise PreflightError("server destination must be a plain approved SSH or HTTPS Git URL")
    try:
        if "://" in url:
            parts = urllib.parse.urlsplit(url)
            scheme, user, host, port, path = parts.scheme, parts.username, parts.hostname, parts.port, parts.path
            if parts.password is not None or (scheme == "https" and "@" in parts.netloc):
                raise PreflightError("server push destination must not contain embedded credentials")
        else:
            match = re.fullmatch(r"(?:(?P<user>[a-zA-Z0-9_.-]+)@)?(?P<host>[a-zA-Z0-9.-]+):(?P<path>[^:]+)", url)
            if not match:
                raise PreflightError("server destination must be approved SSH or HTTPS Git URL")
            scheme, user, host, port, path = "ssh", match["user"], match["host"], None, match["path"]
    except ValueError as error:
        if isinstance(error, PreflightError):
            raise
        raise PreflightError("invalid server push destination") from error
    if scheme not in {"https", "ssh"} or not host or (user is not None and not re.fullmatch(r"[a-zA-Z0-9_.-]+", user)):
        raise PreflightError("server push destination must be approved SSH or HTTPS Git URL")
    host = host.lower().rstrip(".")
    github_domains = ("github.com", "github.dev", "github.io", "githubusercontent.com", "githubassets.com")
    approved_github_repo = host == "github.com" and path.lstrip("/").removesuffix(".git").lower() == "ifmain/garlic-server"
    if not approved_github_repo and any(host == domain or host.endswith("." + domain) for domain in github_domains):
        raise PreflightError("the server push destination cannot be on a known GitHub domain")
    if not re.fullmatch(r"(?:[a-zA-Z0-9.-]+|[0-9a-f:]+)", host):
        raise PreflightError("invalid approved server host")
    if not path or path == "/" or path.startswith("//") or not re.fullmatch(r"[/A-Za-z0-9_.~-]+", path):
        raise PreflightError("server push destination must identify a repository")
    if any(segment in {".", ".."} for segment in path.split("/")):
        raise PreflightError("server destination cannot include dot path segments")
    if port == 0:
        raise PreflightError("server destination port must be nonzero")
    return scheme, user, host, port or (22 if scheme == "ssh" else 443), path


def verify_server_remote(root, name, approved_url):
    expected = approved_remote_key(approved_url)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name):
        raise PreflightError("invalid configured server remote name")
    actual = git(root, "configured server push URL check", "remote", "get-url", "--push", "--all", name).splitlines()
    if len(actual) != 1:
        raise PreflightError("server remote must have exactly one effective push URL")
    if approved_remote_key(actual[0]) != expected:
        raise PreflightError("configured server push URL does not match the approved destination")
    # Keep path, user, and raw URLs out of stdout.
    return {"remote": name, "host": expected[2]}


def file_sha256(path):
    if path.is_symlink() or not path.is_file():
        raise PreflightError(f"missing regular file: {path.name}")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def check_windows(path):
    expected = {
        "Garlic/Garlic.exe", "Garlic/GarlicManager.exe",
        "Garlic/garlic-internal-network.exe", "Garlic/garlic-snapshot-reader.exe",
        "Garlic/vcruntime140.dll", "Garlic/wintun.dll",
    }
    try:
        with zipfile.ZipFile(path) as archive:
            names = set()
            folded = set()
            for item in archive.infolist():
                name = item.filename
                parts = name.rstrip("/").split("/")
                if (parts[0] != "Garlic" or any(p in {"", ".", ".."} for p in parts)
                    or "\\" in name or ":" in name or name.casefold().rstrip("/") in folded
                    or stat.S_ISLNK(item.external_attr >> 16)):
                    raise PreflightError("Windows ZIP contains an unsafe or duplicate member")
                folded.add(name.casefold().rstrip("/"))
                if not item.is_dir():
                    names.add(name)
            if not expected.issubset(names) or archive.testzip() is not None:
                raise PreflightError("Windows ZIP package layout or integrity check failed")
            for item in expected:
                with archive.open(item) as executable:
                    if executable.read(2) != b"MZ":
                        raise PreflightError("Windows ZIP contains an invalid executable header")
    except (OSError, zipfile.BadZipFile, RuntimeError) as error:
        raise PreflightError("Windows ZIP could not be inspected") from error


def apk_metadata(path, aapt, java, apksigner_jar, expected_id, expected_code, version, cert):
    if any(Path(exe).suffix.lower() in {".bat", ".cmd"} for exe in (aapt, java)):
        raise PreflightError("pass local aapt and java executables, not shell scripts")
    output = run_local("APK package metadata check", [aapt, "dump", "badging", path])
    packages = re.findall(r"^package: name='([^']+)' versionCode='([^']+)' versionName='([^']+)'", output, re.MULTILINE)
    expected_name = version if expected_id == "ru.ifmain.garlic" else f"{version}-alpha"
    if packages != [(expected_id, expected_code, expected_name)]:
        raise PreflightError(f"wrong APK package ID, versionCode or versionName: {path.name}")
    output = run_local("APK signature verification", [java, "-jar", apksigner_jar, "verify", "--print-certs", path], timeout=60)
    certs = re.findall(r"^Signer #[0-9]+ certificate SHA-256 digest:\s*([0-9a-fA-F]{64})\s*$", output, re.MULTILINE)
    if [x.lower() for x in certs] != [cert]:
        raise PreflightError(f"unexpected APK signer: {path.name}")
    return {"application_id": expected_id, "version_code": int(expected_code), "certificate_sha256": cert}


def check_artifacts(args):
    stem = f"Garlic-{args.version}-alpha"
    # This fixed set deliberately ignores Demo, stale preview, and unrelated outputs.
    specs = [
        ("windows", f"{stem}-Windows-x64.zip", args.windows_sha256, None),
        ("android_upgrade", f"{stem}-Android-Upgrade.apk", args.android_upgrade_sha256, "ru.ifmain.garlic"),
    ]
    if args.android_preview_sha256:
        specs.append(("android_preview", f"{stem}-Android-Preview.apk", args.android_preview_sha256, "ru.ifmain.garlic.preview"))
    files = []
    for kind, basename, digest, application_id in specs:
        path = args.artifacts_dir / basename
        if file_sha256(path) != digest:
            raise PreflightError(f"SHA-256 mismatch: {basename}")
        extra = {}
        if application_id:
            extra = apk_metadata(path, args.aapt, args.java, args.apksigner_jar,
                                 application_id, args.android_version_code, args.version, args.android_certificate_sha256)
        else:
            check_windows(path)
        # Don't admit an artifact changed while external tools were inspecting it.
        if file_sha256(path) != digest:
            raise PreflightError(f"artifact changed during inspection: {basename}")
        files.append({"kind": kind, "file": basename, "sha256": digest, **extra})
    legacy_apk = args.artifacts_dir / "garlic-alpha.apk"
    if file_sha256(legacy_apk) != args.android_upgrade_sha256 or legacy_apk.stat().st_size > 64 * 1024 * 1024:
        raise PreflightError("legacy updater APK exceeds its download limit or differs from upgrade")
    files.append({"kind": "android_legacy_download", "file": legacy_apk.name, "sha256": args.android_upgrade_sha256})
    installer_digest = getattr(args, "windows_installer_sha256", None)
    if installer_digest:
        from base64 import b64decode
        from xml.etree import ElementTree
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
        name = "Garlic-Alpha-Windows-x64.exe"
        setup = args.artifacts_dir / name
        signature = args.artifacts_dir / (name + ".sig")
        if file_sha256(setup) != installer_digest or setup.stat().st_size > 64 << 20:
            raise PreflightError("legacy Windows installer size or digest differs")
        sig_digest = file_sha256(signature)
        public = ElementTree.parse(Path(__file__).resolve().parents[2] / "common/apps/windows/release-public.xml")
        def number(field):
            return int.from_bytes(b64decode(public.findtext(field), validate=True), "big")
        key = rsa.RSAPublicNumbers(number("Exponent"), number("Modulus")).public_key()
        try:
            key.verify(signature.read_bytes(), setup.read_bytes(), padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature as exc:
            raise PreflightError("legacy Windows installer signature rejected") from exc
        if file_sha256(setup) != installer_digest or file_sha256(signature) != sig_digest:
            raise PreflightError("legacy Windows installer changed during verification")
        files.extend([{"kind": "windows_legacy_installer", "file": name, "sha256": installer_digest},
                      {"kind": "windows_legacy_signature", "file": signature.name, "sha256": sig_digest}])
    elif getattr(args, "mode", "") == "release" and tuple(map(int,args.version.split("."))) >= (0,9,30):
        raise PreflightError("missing --windows-installer-sha256 for legacy Windows updates")
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for name in ("artifacts", "release"):
        mode = modes.add_parser(name)
        mode.add_argument("--version", type=release_version, required=True)
        mode.add_argument("--artifacts-dir", type=Path, required=True)
        mode.add_argument("--windows-installer-sha256", type=sha256_value)
        mode.add_argument("--windows-sha256", type=sha256_value, required=True)
        mode.add_argument("--android-upgrade-sha256", type=sha256_value, required=True)
        mode.add_argument("--android-preview-sha256", type=sha256_value)
        mode.add_argument("--android-version-code", type=version_code, required=True)
        mode.add_argument("--android-certificate-sha256", type=sha256_value, required=True)
        mode.add_argument("--aapt", type=Path, required=True)
        mode.add_argument("--java", type=Path, required=True)
        mode.add_argument("--apksigner-jar", type=Path, required=True)
        if name == "release":
            mode.add_argument("--client-root", type=Path, required=True)
            mode.add_argument("--client-revision", type=revision_value, required=True)
            mode.add_argument("--tag", required=True)
            mode.add_argument("--server-root", type=Path, required=True)
            mode.add_argument("--server-revision", type=revision_value, required=True)
            mode.add_argument("--server-remote", required=True)
            mode.add_argument("--approved-server-url", required=True)
    args = parser.parse_args()
    response = {"mode": args.mode, "version": args.version, "external_actions_performed": False}
    try:
        if args.mode == "release":
            require_clean(args.client_root, args.client_revision, "client")
            require_clean(args.server_root, args.server_revision, "server")
            require_separate_checkouts(args.client_root, args.server_root)
            response["client_revision"] = args.client_revision
            response["server_revision"] = args.server_revision
            response["client_tag"] = check_tag(args.client_root, args.client_revision, args.tag, args.version)
            response["server_destination"] = verify_server_remote(args.server_root, args.server_remote, args.approved_server_url)
        response["files"] = check_artifacts(args)
        if args.mode == "release":
            require_clean(args.client_root, args.client_revision, "client")
            require_clean(args.server_root, args.server_revision, "server")
            if response["client_tag"] != check_tag(args.client_root, args.client_revision, args.tag, args.version):
                raise PreflightError("the local client tag changed during preflight")
            if response["server_destination"] != verify_server_remote(args.server_root, args.server_remote, args.approved_server_url):
                raise PreflightError("the server push destination changed during preflight")
    except (PreflightError, OSError) as error:
        parser.exit(1, f"preflight failed: {error}\n")
    # Passing local metadata is not proof of client migration, rollout, or publication.
    json.dump(response, sys.stdout, indent=2, sort_keys=True)
    print()


if __name__ == "__main__":
    main()
