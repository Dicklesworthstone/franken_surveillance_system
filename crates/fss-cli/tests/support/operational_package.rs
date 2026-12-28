#![forbid(unsafe_code)]
//! Run the same scenarios against Cargo products or an explicit installed
//! package. A missing installed alias must fail instead of falling back.
use std::path::PathBuf;
use std::process::Command;

pub(crate) fn installed() -> Option<PathBuf> {
    std::env::var_os("FSS_OPERATIONAL_PACKAGE").map(PathBuf::from)
}

pub(crate) fn command(name: &'static str) -> Command {
    assert!(matches!(name, "fss" | "fss-event" | "fss-file" | "fss-mcp"));
    if let Some(dir) = installed() {
        // The test runner selects the package, never an RPC or a fixture.
        // Resolve it before any child changes working directory.
        assert!(
            dir.is_absolute(),
            "FSS_OPERATIONAL_PACKAGE must be absolute"
        );
        let executable = dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
        return Command::new(executable);
    }
    match name {
        "fss" => Command::new(env!("CARGO_BIN_EXE_fss")),
        "fss-mcp" => Command::new(env!("CARGO_BIN_EXE_fss-mcp")),
        alias => Command::new(fss_cli::multicall::test_shim_path(
            env!("CARGO_BIN_EXE_fss"),
            alias,
        )),
    }
}
