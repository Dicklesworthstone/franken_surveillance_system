#![forbid(unsafe_code)]
//! Exercise the offline source pin and destination verification through the installed CLI grammar.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use fss_core::json_input::{Value, parse};
use fss_core::{CanonicalEncode, ContentDigest, TimestampNs};
use fss_object::ObjectManifest;
use fss_pack::{
    PACK_KIND_OBJECT_MANIFEST, PACK_KIND_RAW_PAYLOAD, PackConfig, PackObjectInput, PackStore,
    VirtualRootRecord,
};
use fss_publication::SlotName;

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(verb: &str, store: &Path, extra: &[&str]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(["archive", verb, "--root"])
        .arg(store)
        .args(["--root-id", "test-root", "--json"])
        .args(extra)
        .output()
}

#[test]
fn independently_saved_pin_still_verifies_after_source_is_removed() -> Result<(), Box<dyn Error>> {
    let path = std::env::temp_dir().join(format!("fss-replica-operator-{}", std::process::id()));
    fs::create_dir(&path)?;
    let tmp = Fixture(path);
    let original = tmp.0.join("original");
    let destination = tmp.0.join("mirror");
    let data = b"private payload never included in operator receipts";
    let store = PackStore::open(&original, PackConfig::default())?;
    let leaf = ContentDigest::sha256(data);
    let manifest = ObjectManifest::new("operator-fixture", [leaf], None)?;
    let body = manifest.canonical_bytes();
    let root = VirtualRootRecord::from_manifest(
        &SlotName::parse("test-root")?,
        &manifest,
        (data.len() + body.len()) as u64,
        1,
        TimestampNs(0),
    )?;
    store.publish_graph(
        &[
            PackObjectInput::new(PACK_KIND_RAW_PAYLOAD, 0, data),
            PackObjectInput::new(PACK_KIND_OBJECT_MANIFEST, 0, &body),
        ],
        root.clone(),
    )?;
    let locked = run("pin-root", &original, &[])?;
    assert!(!locked.status.success());
    assert!(std::str::from_utf8(&locked.stdout)?.contains("ERR-PACK-STORE-LOCKED-001"));
    drop(store);

    let pin_result = run("pin-root", &original, &[])?;
    assert!(
        pin_result.status.success(),
        "{}",
        String::from_utf8_lossy(&pin_result.stdout)
    );
    let pin_text = std::str::from_utf8(&pin_result.stdout)?;
    assert!(!pin_text.contains("private payload"));
    let Value::Object(fields) = parse(pin_text)? else {
        return Err("pin report was not an object".into());
    };
    let pin = fields
        .get("root_record_digest")
        .and_then(Value::text)
        .ok_or("missing pin")?;
    assert_eq!(pin, root.record_digest().to_text());

    let destination_text = destination.to_str().ok_or("test destination encoding")?;
    let unapproved = run(
        "copy-root",
        &original,
        &["--expected-record", pin, "--destination", destination_text],
    )?;
    assert!(!unapproved.status.success());
    assert!(std::str::from_utf8(&unapproved.stdout)?.contains("--allow-originals"));
    assert!(!destination.exists());
    let copy_args = [
        "--allow-originals",
        "--expected-record",
        pin,
        "--destination",
        destination_text,
    ];
    let before_source = contents(&original)?;
    let wrong_pin = leaf.to_text();
    let refused = run(
        "copy-root",
        &original,
        &[
            "--allow-originals",
            "--expected-record",
            &wrong_pin,
            "--destination",
            destination_text,
        ],
    )?;
    assert!(!refused.status.success());
    let limited = run(
        "copy-root",
        &original,
        &[
            "--expected-record",
            pin,
            "--destination",
            destination_text,
            "--allow-originals",
            "--max-read-bytes",
            "1",
        ],
    )?;
    assert!(!limited.status.success());
    assert!(!destination.exists());
    assert_eq!(
        fs::read_dir(&tmp.0)?.count(),
        1,
        "private staging survived refusal"
    );
    let nested = original.join("nested");
    assert!(
        !run(
            "copy-root",
            &original,
            &[
                "--expected-record",
                pin,
                "--allow-originals",
                "--destination",
                nested.to_str().ok_or("nested destination encoding")?
            ]
        )?
        .status
        .success()
    );
    let copied = run("copy-root", &original, &copy_args)?;
    assert!(
        copied.status.success(),
        "{}",
        String::from_utf8_lossy(&copied.stdout)
    );
    let Value::Object(copy_report) = parse(std::str::from_utf8(&copied.stdout)?)? else {
        return Err("copy report was not an object".into());
    };
    assert_eq!(
        copy_report.get("root_record_digest").and_then(Value::text),
        Some(pin)
    );
    assert_eq!(contents(&original)?, before_source);
    assert_eq!(fs::read_dir(&tmp.0)?.count(), 2);
    let before_target = contents(&destination)?;
    assert!(!run("copy-root", &original, &copy_args)?.status.success());
    assert_eq!(contents(&destination)?, before_target);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&destination)?.permissions().mode() & 0o077, 0);
    }
    fs::remove_dir_all(&original)?;
    let args = ["--expected-record", pin];
    let verified = run("verify-replica", &destination, &args)?;
    assert!(verified.status.success());
    let Value::Object(report) = parse(std::str::from_utf8(&verified.stdout)?)? else {
        return Err("verification report was not an object".into());
    };
    assert_eq!(
        report.get("root_record_digest").and_then(Value::text),
        Some(pin)
    );
    assert!(!run("verify-replica", &destination, &[])?.status.success());
    assert!(
        !run(
            "verify-replica",
            &destination,
            &["--expected-record", &leaf.to_text()]
        )?
        .status
        .success()
    );
    assert!(
        !run(
            "verify-replica",
            &destination,
            &["--expected-record", pin, "--max-objects", "1"]
        )?
        .status
        .success()
    );
    // A cold inspection must never repair a torn catalog or discard a deletion record.
    // Both verbs must leave every stored byte and directory entry unchanged.
    let roots = destination.join("objects/roots");
    for name in ["catalog.fssr", "object-tombstones.fssr"] {
        let file = roots.join(name);
        let intact = fs::read(&file)?;
        let mut torn = intact.clone();
        torn.extend_from_slice(&[0xca, 0xfe]);
        fs::write(&file, &torn)?;
        let before = contents(&destination)?;
        for (verb, opts) in [("pin-root", &[][..]), ("verify-replica", &args[..])] {
            assert!(!run(verb, &destination, opts)?.status.success());
            assert_eq!(contents(&destination)?, before);
        }
        fs::remove_file(&file)?;
        assert!(!run("verify-replica", &destination, &args)?.status.success());
        assert!(!file.exists());
        fs::write(file, intact)?;
    }
    let before = contents(&destination)?;
    assert!(run("verify-replica", &destination, &args)?.status.success());
    assert_eq!(contents(&destination)?, before);
    let budget = run("pin-root", &destination, &["--max-read-bytes", "1"])?;
    assert!(!budget.status.success());
    assert!(std::str::from_utf8(&budget.stdout)?.contains("byte allowance"));
    assert!(!run("verify-replica", &original, &args)?.status.success());
    assert!(!original.exists());
    Ok(())
}

fn contents(root: &Path) -> std::io::Result<std::collections::BTreeMap<PathBuf, Vec<u8>>> {
    let mut out = std::collections::BTreeMap::new();
    for child in fs::read_dir(root)? {
        let path = child?.path();
        if path.is_dir() {
            out.insert(path.clone(), Vec::new());
            out.extend(contents(&path)?);
        } else {
            out.insert(path.clone(), fs::read(path)?);
        }
    }
    Ok(out)
}
