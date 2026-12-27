#![forbid(unsafe_code)]
use super::*;
use std::fs;

type Test = Result<(), Box<dyn std::error::Error>>;

const SOURCE: &[u8] = b"v 0 0 0\nv 2 0 0\nv 0 3 0\nf 1 2 3\n";

fn fixture(test: impl FnOnce(&Path, &Path) -> Test) -> Test {
    let cx = local_authority(&std::env::temp_dir()).map_err(|e| e.0)?;
    let dir = fss_reference::ScopedLedgerDir::new("mesh_compile", &cx)?;
    let input = dir.path().join("source.obj");
    let out = dir.path().join("local.fsstwin");
    fs::write(&input, SOURCE)?;
    let result = test(&input, &out);
    drop(dir);
    cx.drain_and_finalize();
    result
}

fn request<'a>(input: &'a Path, output: &'a Path) -> Options<'a> {
    Options {
        input,
        output,
        format: MeshFormat::Obj,
        pin: Some(ContentDigest::sha256(SOURCE)),
        up: "z",
        policy: MeshPolicy::default(),
        work: 1_000_000,
    }
}

#[test]
fn cancelled_at_last_checkpoint_and_changed_source_leave_no_file() -> Test {
    fixture(|input, out| {
        let control = RequestControl::uncancelled();
        let parent = out.parent().ok_or("fixture parent")?;
        let cx = local_authority(parent).map_err(|e| e.0)?;
        cx.set_cancel_at_checkpoint("twin_compile:publish");
        let result = Request {
            control: &control,
            cx: &cx,
        }
        .run(&request(input, out));
        cx.drain_and_finalize();
        assert!(matches!(result, Err((ref text,_)) if text.contains(ERR_CLI_READ_CANCELLED)));
        assert!(!out.try_exists()?);
        let cx = local_authority(parent).map_err(|e| e.0)?;
        let package =
            fss_twin::asset_bridge::compile_obj_to_fsstwin1(std::str::from_utf8(SOURCE)?, Z_UP)?;
        fs::write(input, b"changed source")?;
        let result = Request {
            control: &control,
            cx: &cx,
        }
        .publish(&request(input, out), SOURCE, &package.bytes);
        cx.drain_and_finalize();
        assert!(matches!(result, Err((ref text,_)) if text.contains("source changed")));
        assert!(!out.try_exists()?);
        assert_eq!(
            fs::read_dir(input.parent().ok_or("fixture parent")?)?.count(),
            1
        );
        Ok(())
    })
}

#[test]
fn competing_output_is_never_overwritten() -> Test {
    fixture(|_, out| {
        let result = publish_new_artifact(out, b"pending", |_| fs::write(out, b"winner"));
        assert!(result.is_err());
        assert_eq!(fs::read(out)?, b"winner");
        Ok(())
    })
}

#[cfg(unix)]
#[test]
fn substituted_stage_is_neither_linked_nor_cleaned_up() -> Test {
    fixture(|_, out| {
        let mut replacement = None;
        let result = publish_new_artifact(out, b"owned", |stage| {
            fs::rename(stage, stage.with_extension("old"))?;
            fs::write(stage, b"other writer")?;
            replacement = Some(stage.to_path_buf());
            Ok(())
        });
        assert!(result.is_err());
        assert!(!out.try_exists()?);
        assert_eq!(
            fs::read(replacement.ok_or("substitution did not execute")?)?,
            b"other writer"
        );
        Ok(())
    })
}
