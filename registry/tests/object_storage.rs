use age::x25519;
use ed25519_dalek::SigningKey;
use garlic_registry::snapshot;
use std::{env, fs, path::PathBuf, process::Command};

// Explicit opt-in because this test creates and removes one remote object.
#[test]
#[ignore]
fn encrypted_snapshot_round_trip() {
    let bucket = env::var("GARLIC_TEST_BUCKET").expect("test bucket");
    let mut random = [0; 32];
    getrandom::fill(&mut random).unwrap();
    let publisher = SigningKey::from_bytes(&random);
    let recipient = x25519::Identity::generate();
    let scope: [u8; 16] = publisher.verifying_key().as_bytes()[..16]
        .try_into()
        .unwrap();
    let object: String = scope.iter().map(|b| format!("{b:02x}")).collect();
    let remote = format!("s3://{bucket}/{object}");
    let dir = env::temp_dir().join(&object);
    fs::create_dir(&dir).unwrap();
    let source = dir.join("out.age");
    let dest = dir.join("in.age");
    let encoded = snapshot::seal(
        &scope,
        b"synthetic registry fixture",
        &publisher,
        &[recipient.to_public()],
    )
    .unwrap();
    fs::write(&source, &encoded).unwrap();
    let copy = |from: PathBuf, to: PathBuf| {
        Command::new("yc")
            .args(["storage", "s3", "cp"])
            .arg(from)
            .arg(to)
            .arg("--quiet")
            .status()
            .unwrap()
            .success()
    };
    assert!(copy(source.clone(), PathBuf::from(&remote)));
    let downloaded = copy(PathBuf::from(&remote), dest.clone());
    let removed = Command::new("yc")
        .args(["storage", "s3", "rm", &remote, "--quiet"])
        .status()
        .unwrap()
        .success();
    assert!(downloaded && removed);
    let result = fs::read(&dest).unwrap();
    assert_eq!(encoded, result);
    assert_eq!(
        snapshot::open(&scope, &result, &publisher.verifying_key(), &recipient).unwrap(),
        b"synthetic registry fixture"
    );
    fs::remove_file(source).unwrap();
    fs::remove_file(dest).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[test]
#[ignore]
fn restore_deleted_object_from_ru1() {
    let bucket = env::var("GARLIC_TEST_BUCKET").unwrap();
    let host = env::var("GARLIC_TEST_BACKUP_HOST").unwrap();
    let identity = env::var("GARLIC_TEST_SSH_KEY").unwrap();
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).unwrap();
    let publisher = SigningKey::from_bytes(&seed);
    let scope: [u8; 16] = publisher.verifying_key().as_bytes()[..16]
        .try_into()
        .unwrap();
    let name: String = scope.iter().map(|b| format!("{b:02x}")).collect();
    let remote = format!("s3://{bucket}/{name}");
    let root = env::temp_dir().join(&name);
    fs::create_dir(&root).unwrap();
    let local = root.join("snapshot.age");
    let recipient = x25519::Identity::generate();
    let payload = b"synthetic disaster recovery fixture";
    let cipher = snapshot::seal(&scope, payload, &publisher, &[recipient.to_public()]).unwrap();
    fs::write(&local, &cipher).unwrap();
    let sync = |mode: &str| {
        let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tools/sync_snapshot.py");
        let mut cmd = Command::new("python");
        cmd.arg(script).args([
            mode,
            &name,
            "--bucket",
            &bucket,
            "--host",
            &host,
            "--identity",
            &identity,
        ]);
        if mode == "publish" {
            cmd.arg(&local);
        }
        cmd.status().unwrap().success()
    };
    let yc = |args: &[&str]| {
        Command::new("yc")
            .args(["storage", "s3"])
            .args(args)
            .status()
            .unwrap()
            .success()
    };
    assert!(sync("publish"));
    assert!(yc(&["rm", &remote, "--quiet"]));
    fs::remove_file(&local).unwrap();
    assert!(sync("restore"));
    assert!(yc(&["cp", &remote, local.to_str().unwrap(), "--quiet"]));
    let recovered = fs::read(&local).unwrap();
    assert_eq!(cipher, recovered);
    assert_eq!(
        snapshot::open(&scope, &recovered, &publisher.verifying_key(), &recipient).unwrap(),
        payload
    );
    assert!(yc(&["rm", &remote, "--quiet"]));
    let cleanup = format!("cd ~/garlic/registry-backup && rm -- {name} {name}.lock");
    assert!(
        Command::new("ssh")
            .args([
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "IdentitiesOnly=yes",
                "-i",
                &identity,
                "--",
                &host,
                &cleanup
            ])
            .status()
            .unwrap()
            .success()
    );
    fs::remove_file(local).unwrap();
    fs::remove_dir(root).unwrap();
}
