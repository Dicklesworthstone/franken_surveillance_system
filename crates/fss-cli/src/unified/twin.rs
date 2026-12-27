#![forbid(unsafe_code)]
//! Offline authoring only. The caller chooses both local paths. No site,
//! live camera, observation history or calibration is opened or activated.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::Path;

use fss_core::{BudgetVector, ContentDigest, ContextAuthority, OperationId, RootAuthoritySpec};
use fss_geometry::{GeometryError, WorkBudget};
use fss_reference::ReplayCx;
use fss_twin::SurfaceKind;
use fss_twin::asset_bridge::{
    AssetBridgeError, CompiledTwinPackage, DEFAULT_ASSET_WORK, MAX_ASSET_BYTES, MeshFormat,
    MeshPolicy, compile_mesh,
};

use crate::RequestControl;
use crate::error::{ERR_CLI_READ_CANCELLED, ERR_CLI_RUNTIME_FAILURE, ExitIdentity};
use crate::json_output::{object, string};
use crate::quickstart_cmd::{open_regular_nofollow, publish_new_artifact};
use crate::token::ArgToken;

const SCHEMA: &str = "fss.twin_compile.v1";
const Z_UP: [[f64; 3]; 3] = [[1., 0., 0.], [0., 1., 0.], [0., 0., 1.]];
const Y_UP: [[f64; 3]; 3] = [[1., 0., 0.], [0., 0., -1.], [0., 1., 0.]];

struct Options<'a> {
    input: &'a Path,
    output: &'a Path,
    format: MeshFormat,
    pin: Option<ContentDigest>,
    up: &'a str,
    policy: MeshPolicy<'a>,
    work: u64,
}

fn options(args: &[ArgToken]) -> Result<Options<'_>, &'static str> {
    let mut values = BTreeMap::new();
    let mut json = false;
    let mut args = args.iter().map(ArgToken::as_str);
    while let Some(key) = args.next() {
        if key == "--json" {
            if json {
                return Err("duplicate --json");
            }
            json = true;
            continue;
        }
        if !matches!(
            key,
            "--input"
                | "--out"
                | "--units"
                | "--up"
                | "--handedness"
                | "--source-sha256"
                | "--work-units"
                | "--object"
                | "--feature"
                | "--epoch"
                | "--surface"
                | "--support"
                | "--opaque"
        ) {
            return Err("unsupported twin compile option");
        }
        let value = args
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or("missing twin compile option value")?;
        if values.insert(key, value).is_some() {
            return Err("duplicate twin compile option");
        }
    }
    let get = |key: &str| {
        values
            .get(key)
            .copied()
            .ok_or("missing required twin compile option")
    };
    let input = Path::new(get("--input")?);
    let output = Path::new(get("--out")?);
    let format = match input.extension().and_then(|ext| ext.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("obj") => MeshFormat::Obj,
        Some(ext) if ext.eq_ignore_ascii_case("glb") => MeshFormat::Glb,
        _ => return Err("input must be an OBJ or GLB file"),
    };
    if get("--handedness")? != "right" {
        return Err("reflected or undeclared handedness is unsupported");
    }
    let up = get("--up")?;
    if !matches!(up, "z" | "y") || format == MeshFormat::Glb && up != "y" {
        return Err("OBJ requires --up z or y. GLB requires --up y");
    }
    let declared_metres = match get("--units")? {
        "relative" => false,
        "meters" => true,
        _ => return Err("units must be relative or meters"),
    };
    let mut policy = MeshPolicy {
        declared_metres,
        ..MeshPolicy::default()
    };
    let role_flags = [
        "--object",
        "--feature",
        "--epoch",
        "--surface",
        "--support",
        "--opaque",
    ];
    if role_flags.iter().any(|key| values.contains_key(key)) {
        if !role_flags.iter().all(|key| values.contains_key(key)) {
            return Err(
                "a mesh role requires object, feature, epoch, surface, support and opaque together",
            );
        }
        policy.object = get("--object")?;
        policy.feature = get("--feature")?;
        policy.epoch = get("--epoch")?;
        policy.surface = match get("--surface")? {
            "unknown" => SurfaceKind::Unknown,
            "pedestrian_path" => SurfaceKind::PedestrianPath,
            "grass" => SurfaceKind::Grass,
            "stairs" => SurfaceKind::Stairs,
            "deck" => SurfaceKind::Deck,
            "structure" => SurfaceKind::Structure,
            _ => return Err("unrecognized mesh surface"),
        };
        policy.support = get("--support")?
            .parse()
            .map_err(|_| "support must be true or false")?;
        policy.opaque = get("--opaque")?
            .parse()
            .map_err(|_| "opaque must be true or false")?;
    }
    let pin = values
        .get("--source-sha256")
        .map(|text| {
            ContentDigest::parse(text)
                .ok()
                .filter(|pin| {
                    pin.algorithm() == fss_core::DigestAlgorithm::Sha256
                        && pin.to_string() == **text
                        && pin.bytes() != [0; 32]
                })
                .ok_or("expected a canonical source SHA-256 digest")
        })
        .transpose()?;
    let work = values
        .get("--work-units")
        .map(|text| {
            text.parse::<u64>()
                .ok()
                .filter(|n| (1..=DEFAULT_ASSET_WORK).contains(n))
                .ok_or("work units must be 1..=536870912")
        })
        .transpose()?
        .unwrap_or(DEFAULT_ASSET_WORK);
    Ok(Options {
        input,
        output,
        format,
        pin,
        up,
        policy,
        work,
    })
}

type Failure = (String, ExitIdentity);
type ResultOf<T> = Result<T, Failure>;

fn runtime(message: &str) -> Failure {
    refused(ERR_CLI_RUNTIME_FAILURE, message)
}

fn cancelled() -> Failure {
    refused(ERR_CLI_READ_CANCELLED, "cancelled before publication")
}

fn refused(code: &str, message: &str) -> Failure {
    (
        object(&[
            ("schema", string("fss.cli_error.v1")),
            ("error_id", string(code)),
            ("message", string(message)),
        ]),
        ExitIdentity::RUNTIME_FAILURE,
    )
}

fn local_authority(root: &Path) -> ResultOf<ReplayCx> {
    let denied = || runtime("local mesh file authority unavailable");
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:twin-compile".into(),
        operation_id: OperationId::parse("operation:twin-compile").map_err(|_| denied())?,
        principal: "principal:local-operator".into(),
        capabilities: vec!["ADP-REPLAY-001".into()],
        deadline: None,
        priority: 10,
        // Source read and revalidation, package write and readback.
        budgets: BudgetVector::builder()
            .bytes(4 * MAX_ASSET_BYTES as u64)
            .build()
            .map_err(|_| denied())?,
        privacy_scope: "privacy:local-authorized-files".into(),
        retention_scope: "retention:operator-selected-report".into(),
        anchor_universe: ContentDigest::sha256(SCHEMA.as_bytes()),
        generation: 1,
    })
    .map_err(|_| denied())?;
    // A missing output directory is never a request to create a store.
    let root = std::path::absolute(root).map_err(|_| denied())?;
    ReplayCx::from_context_authority_existing(&authority, root).map_err(|_| denied())
}

struct Request<'a> {
    control: &'a RequestControl<'a>,
    cx: &'a ReplayCx,
}

impl Request<'_> {
    fn check(&self, stage: &'static str) -> ResultOf<()> {
        if self.control.is_cancelled() || self.cx.checkpoint(stage).is_err() {
            return Err(cancelled());
        }
        Ok(())
    }

    fn source(&self, options: &Options<'_>) -> ResultOf<Vec<u8>> {
        self.check("twin_compile:source")?;
        let unreadable = |_| runtime("source must be a readable regular file");
        let mut file = open_regular_nofollow(options.input).map_err(unreadable)?;
        let len = file.metadata().map_err(unreadable)?.len();
        if len == 0 || len > MAX_ASSET_BYTES as u64 {
            return Err(runtime("source size outside 1..=67108864"));
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(len as usize)
            .map_err(|_| runtime("source allocation refused"))?;
        bytes.resize(len as usize, 0);
        for chunk in bytes.chunks_mut(65536) {
            self.check("twin_compile:read")?;
            file.read_exact(chunk).map_err(unreadable)?;
        }
        if file.read(&mut [0]).map_err(unreadable)? != 0 {
            return Err(runtime("source changed during read"));
        }
        Ok(bytes)
    }

    fn verify(&self, path: &Path, expected: &[u8], failure: &'static str) -> ResultOf<()> {
        self.check("twin_compile:verify")?;
        let mut file = open_regular_nofollow(path).map_err(|_| runtime(failure))?;
        let mut buffer = [0; 8192];
        for chunk in expected.chunks(buffer.len()) {
            self.check("twin_compile:compare")?;
            let slice = &mut buffer[..chunk.len()];
            file.read_exact(slice).map_err(|_| runtime(failure))?;
            if chunk != slice {
                return Err(runtime(failure));
            }
        }
        if file.read(&mut [0]).map_err(|_| runtime(failure))? != 0 {
            return Err(runtime(failure));
        }
        Ok(())
    }

    fn publish(&self, options: &Options<'_>, input: &[u8], bytes: &[u8]) -> ResultOf<()> {
        self.check("twin_compile:stage")?;
        let mut refusal = None;
        let mut linking = false;
        let result = publish_new_artifact(options.output, bytes, |stage| {
            let check = self
                .verify(stage, bytes, "staged package changed")
                .and_then(|()| {
                    self.verify(options.input, input, "source changed before publication")
                })
                .and_then(|()| self.check("twin_compile:publish"));
            if let Err(reason) = check {
                refusal = Some(reason);
                return Err(io::Error::other("mesh revalidation failed"));
            }
            linking = true;
            Ok(())
        });
        if let Err(error) = result {
            if let Some(reason) = refusal {
                return Err(reason);
            }
            if error.kind() == io::ErrorKind::AlreadyExists {
                return Err(runtime("destination already exists"));
            }
            if linking {
                return Err(runtime(
                    "publication indeterminate, verify the destination before retrying",
                ));
            }
            return Err(runtime("cannot stage a new destination"));
        }
        // Visibility is a commit point. Do not convert an acknowledged
        // publication to cancellation after the final name was linked.
        self.cx.checkpoint_post_commit("twin_compile:published");
        Ok(())
    }

    fn run(&self, options: &Options<'_>) -> ResultOf<String> {
        let input = self.source(options)?;
        self.check("twin_compile:hash")?;
        let source = ContentDigest::sha256(&input);
        if options.pin.is_some_and(|pin| pin != source) {
            return Err(runtime("source digest mismatch"));
        }
        let transform = if options.up == "y" { Y_UP } else { Z_UP };
        let interrupted = || self.control.is_cancelled();
        let mut work = WorkBudget::with_cancellation_probe(options.work, &interrupted);
        self.check("twin_compile:compute")?;
        let package = compile_mesh(&input, options.format, transform, options.policy, &mut work)
            .map_err(|error| match error {
                AssetBridgeError::Work(GeometryError::Cancelled) => cancelled(),
                other => runtime(&other.to_string()),
            })?;
        let receipt = receipt(options, &package, source, input.len(), work.used());
        self.publish(options, &input, &package.bytes)?;
        Ok(receipt)
    }
}

fn receipt(
    options: &Options<'_>,
    package: &CompiledTwinPackage,
    source: ContentDigest,
    input_bytes: usize,
    work: u64,
) -> String {
    object(&[
        ("schema", string(SCHEMA)),
        ("outcome", string("published")),
        ("format", string(package.source_format)),
        ("source_sha256", string(&source.to_string())),
        ("twin_sha256", string(&package.digest.to_string())),
        ("input_bytes", input_bytes.to_string()),
        ("output_bytes", package.bytes.len().to_string()),
        ("vertices", package.vertex_count.to_string()),
        ("triangles", package.triangle_count.to_string()),
        ("source_up", string(options.up)),
        ("coordinate_frame", string("RH_Z_UP")),
        (
            "scale",
            string(if options.policy.declared_metres {
                "estimated"
            } else {
                "relative"
            }),
        ),
        ("geometry_error", string("unknown")),
        ("support", options.policy.support.to_string()),
        ("opaque", options.policy.opaque.to_string()),
        ("work_limit", options.work.to_string()),
        ("work_used", work.to_string()),
        ("activated", "false".to_owned()),
        ("calibrated", "false".to_owned()),
    ])
}

pub(super) fn execute(args: &[ArgToken], control: &RequestControl<'_>) -> (String, ExitIdentity) {
    let options = match options(args) {
        Ok(options) => options,
        Err(detail) => return super::malformed_json(detail),
    };
    let parent = options
        .output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let cx = match local_authority(parent) {
        Ok(cx) => cx,
        Err(error) => return error,
    };
    let result = Request { control, cx: &cx }.run(&options);
    cx.drain_and_finalize();
    match result {
        Ok(json) => (json, ExitIdentity::SUCCESS),
        Err(error) => error,
    }
}

#[cfg(test)]
mod tests;
