//! Runs a PoC once in a locked-down container and hands forge's trace to
//! [`crate::trace`].
//!
//! There is no way to run it on the host. The container has no network, no
//! capabilities, a read-only file system and none of the caller's environment.
//! It sees a copy of the project, read-only, and one empty directory for the
//! compiler output. The project's `foundry.toml` is not used: a new one is
//! written that carries over only the settings in [`settings`].

use crate::trace::{Artifact, Report, clean, read};
use crate::{
    FORGE_STDERR_CAP, FORGE_STDOUT_CAP, TempDirs, VerifyError, copy_of, display_path,
    forge_command, forge_program, new_temp_dir, normalized_key, read_config, refuse_dotenv,
    spawn_with_retry, wait_forge,
};
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

/// The forge version whose trace format and cheatcode list were read.
pub const FORGE_VERSION: &str = "1.5.1";
pub const DEFAULT_IMAGE: &str = "realism-gate-trace:1.5.1";
/// Builds [`DEFAULT_IMAGE`].
pub const DOCKERFILE: &str = include_str!("../trace.Dockerfile");

/// The limit inside the container. The caller waits a little longer, so forge
/// is stopped even when this process is gone.
const RUN_SECONDS: u64 = 600;
const GRACE_SECONDS: u64 = 60;

const MAX_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ARTIFACTS_BYTES: u64 = 512 * 1024 * 1024;
const MAX_ARTIFACTS: usize = 20_000;

#[derive(Debug, Clone)]
pub struct TraceRequest {
    /// The Foundry test file, relative to `root` (or absolute and inside it).
    pub poc: PathBuf,
    pub match_test: Option<String>,
    pub root: PathBuf,
    /// `docker`, or a command that takes the same arguments, such as `podman`.
    pub engine: PathBuf,
    pub image: String,
}

#[derive(Debug, Clone)]
pub struct TraceRun {
    pub report: Report,
    /// Settings of the project's `foundry.toml` that were left out.
    pub ignored_settings: Vec<String>,
}

pub fn trace(req: &TraceRequest) -> Result<TraceRun, VerifyError> {
    // The copy and config helpers are shared with verify-fix and name it.
    trace_inner(req).map_err(|e| VerifyError(e.0.replace("verify-fix", "trace")))
}

fn trace_inner(req: &TraceRequest) -> Result<TraceRun, VerifyError> {
    let poc = poc_path(&req.poc, &req.root)?;
    let engine = forge_program(&req.engine)?;
    if req.image.is_empty() || req.image.starts_with('-') {
        return Err(VerifyError(format!("`{}` is not an image name", req.image)));
    }
    let config = read_config(&req.root.join("foundry.toml"))?;
    let (config, ignored_settings) = settings(config.as_ref());

    let mut temps = TempDirs::default();
    let project = temps.push(copy_of(&req.root)?);
    refuse_dotenv(&project, "the copied project")?;
    refuse_inline_config(&project, &project)?;
    let config_path = project.join("foundry.toml");
    std::fs::write(&config_path, config)
        .map_err(|e| VerifyError(format!("{}: {e}", display_path(&config_path))))?;
    let out = temps.push(new_temp_dir()?);

    check_version(&engine, &req.image)?;
    let name = format!(
        "{}-run",
        out.file_name().unwrap_or_default().to_string_lossy()
    );
    let mut cmd = forge_command(&engine);
    cmd.args(run_args(&name, &project, &out, &req.image, user_of(&out))?);
    cmd.args(forge_args(&poc, req.match_test.as_deref()));
    let output = run(&mut cmd, &engine, RUN_SECONDS + GRACE_SECONDS).inspect_err(|_| {
        // Killing the client does not stop the container.
        let _ = forge_command(&engine)
            .args(["rm", "-f", &name])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    })?;
    if output.status.code() == Some(124) {
        return Err(VerifyError(format!(
            "forge did not finish within {RUN_SECONDS} seconds; it was stopped and there is no result"
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let artifacts = artifacts(&out)?;
    let report = read(&stdout, &artifacts, &poc).map_err(|reason| {
        VerifyError(format!(
            "there is no trace to read ({reason}). forge said:\n{}{}",
            said(&stdout, &output.stderr),
            hint(&stdout, &output.stderr)
        ))
    })?;
    Ok(TraceRun {
        report,
        ignored_settings,
    })
}

/// Everything between the engine's name and forge's own arguments.
fn run_args(
    name: &str,
    project: &Path,
    out: &Path,
    image: &str,
    user: Option<String>,
) -> Result<Vec<OsString>, VerifyError> {
    let mount = |source: &Path, target: &str| -> Result<OsString, VerifyError> {
        let source = source.to_str().filter(|s| !s.contains([',', '"', '\n']));
        let source = source.ok_or_else(|| {
            VerifyError(
                "the temp directory's path cannot be mounted; set TMPDIR to a plain one".into(),
            )
        })?;
        Ok(format!("type=bind,source={source},target={target}").into())
    };
    let mut project = mount(project, "/project")?;
    project.push(",readonly");
    let mut args: Vec<OsString> = [
        "run",
        "--rm",
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=512",
        "--memory=4g",
        "--memory-swap=4g",
        "--cpus=2",
        "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=1g",
        "--env=HOME=/tmp",
        "--env=FOUNDRY_PROFILE=default",
        "--workdir=/project",
        "--entrypoint=timeout",
    ]
    .map(OsString::from)
    .to_vec();
    args.push(format!("--name={name}").into());
    if let Some(user) = user {
        args.push(format!("--user={user}").into());
    }
    args.push("--mount".into());
    args.push(project);
    args.push("--mount".into());
    args.push(mount(out, "/out")?);
    args.push(image.into());
    Ok(args)
}

fn forge_args(poc: &str, match_test: Option<&str>) -> Vec<String> {
    let mut args: Vec<String> = [
        "--kill-after=10",
        &RUN_SECONDS.to_string(),
        "forge",
        "test",
        "--json",
        "-vvvv",
        "--offline",
        "--out=/out",
        "--cache-path=/tmp/cache",
    ]
    .map(String::from)
    .to_vec();
    args.push(format!("--match-path={poc}"));
    if let Some(name) = match_test {
        args.push(format!("--match-test={name}"));
    }
    args
}

/// On Linux a bind mount keeps the caller's ownership, so the container runs
/// as the owner of the output directory. Docker Desktop maps it by itself.
#[cfg(unix)]
fn user_of(dir: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(dir).ok()?;
    Some(format!("{}:{}", meta.uid(), meta.gid()))
}

#[cfg(not(unix))]
fn user_of(_: &Path) -> Option<String> {
    None
}

fn run(
    cmd: &mut std::process::Command,
    engine: &Path,
    seconds: u64,
) -> Result<crate::ForgeOutput, VerifyError> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = spawn_with_retry(cmd).map_err(|e| {
        VerifyError(format!(
            "could not run {}: {e}. trace runs a PoC only in a container, so it needs Docker, or --engine podman.",
            engine.display()
        ))
    })?;
    wait_forge(
        &mut child,
        Duration::from_secs(seconds),
        FORGE_STDOUT_CAP,
        FORGE_STDERR_CAP,
    )
}

fn check_version(engine: &Path, image: &str) -> Result<(), VerifyError> {
    let mut cmd = forge_command(engine);
    cmd.args([
        "run",
        "--rm",
        "--pull=never",
        "--network=none",
        "--entrypoint=forge",
        image,
        "--version",
    ]);
    let output = run(&mut cmd, engine, GRACE_SECONDS)?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        return Err(VerifyError(format!(
            "could not start the image `{image}`:\n{}\nBuild it with:\n  \
             realism-gate trace --print-dockerfile | docker build -t {DEFAULT_IMAGE} -",
            said("", &output.stderr)
        )));
    }
    let version = stdout
        .lines()
        .find_map(|l| l.split_once("Version: "))
        .map(|(_, v)| v.trim());
    let supported = version.is_some_and(|v| {
        v.strip_prefix(FORGE_VERSION)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(['-', '+', ' ']))
    });
    if supported {
        return Ok(());
    }
    Err(VerifyError(format!(
        "the image `{image}` has forge {}; trace reads forge {FORGE_VERSION} only, because the \
         trace format and the cheatcode list change between versions",
        clean(version.unwrap_or("of an unknown version"))
    )))
}

fn said(stdout: &str, stderr: &[u8]) -> String {
    format!("{}\n{stdout}", String::from_utf8_lossy(stderr))
        .lines()
        .filter(|l| !l.trim().is_empty())
        .take(12)
        .map(|l| format!("  {}", clean(l)))
        .collect::<Vec<_>>()
        .join("\n")
}

fn hint(stdout: &str, stderr: &[u8]) -> &'static str {
    let text = format!("{stdout}{}", String::from_utf8_lossy(stderr)).to_ascii_lowercase();
    if text.contains("solc") && (text.contains("offline") || text.contains("install")) {
        "\nThe image may lack this project's compiler. Rebuild it with --build-arg SOLC=\"<version>\"; \
         see docs/trace.md."
    } else {
        ""
    }
}

/// The PoC as forge's `--match-path` sees it: relative, with `/`, and with no
/// character that would make the glob match another file.
fn poc_path(poc: &Path, root: &Path) -> Result<String, VerifyError> {
    let bad = |why: &str| VerifyError(format!("{}: {why}", display_path(poc)));
    let relative = if poc.is_absolute() {
        let root = std::path::absolute(root).map_err(|e| bad(&e.to_string()))?;
        poc.strip_prefix(root)
            .map_err(|_| bad("not inside the project in --root"))?
            .to_path_buf()
    } else {
        poc.to_path_buf()
    };
    if !root.join(&relative).is_file() {
        return Err(bad("no such file in the project"));
    }
    let mut parts = Vec::new();
    for part in relative.components() {
        match part {
            Component::CurDir => {}
            Component::Normal(p) => {
                parts.push(p.to_str().ok_or_else(|| bad("not a UTF-8 path"))?);
            }
            _ => return Err(bad("not inside the project in --root")),
        }
    }
    let path = parts.join("/");
    if path.contains(['*', '?', '[', ']', '{', '}', '!', '\\']) {
        return Err(bad("forge reads this name as a pattern; rename the file"));
    }
    Ok(path)
}

enum Setting {
    /// `true` or `false`.
    Flag,
    /// An integer, or one written as a string (`"0x…"`, `"max"`).
    Number,
    /// One word, such as an EVM version.
    Word,
    /// A compiler version number.
    Version,
    /// A path inside the project.
    Path,
    Paths,
    Texts,
}

/// The settings a PoC may need to compile and to run the way its author ran
/// it. Nothing else in the project's config reaches forge.
const SETTINGS: [(&str, Setting); 30] = [
    ("src", Setting::Path),
    ("test", Setting::Path),
    ("script", Setting::Path),
    ("libs", Setting::Paths),
    ("remappings", Setting::Texts),
    ("libraries", Setting::Texts),
    ("solc", Setting::Version),
    ("solc_version", Setting::Version),
    ("auto_detect_solc", Setting::Flag),
    ("evm_version", Setting::Word),
    ("optimizer", Setting::Flag),
    ("optimizer_runs", Setting::Number),
    ("via_ir", Setting::Flag),
    ("use_literal_content", Setting::Flag),
    ("bytecode_hash", Setting::Word),
    ("cbor_metadata", Setting::Flag),
    ("isolate", Setting::Flag),
    ("sender", Setting::Number),
    ("tx_origin", Setting::Number),
    ("initial_balance", Setting::Number),
    ("chain_id", Setting::Number),
    ("gas_limit", Setting::Number),
    ("gas_price", Setting::Number),
    ("code_size_limit", Setting::Number),
    ("memory_limit", Setting::Number),
    ("block_number", Setting::Number),
    ("block_timestamp", Setting::Number),
    ("block_gas_limit", Setting::Number),
    ("block_coinbase", Setting::Number),
    ("block_difficulty", Setting::Number),
];

/// Writes the config the run uses, and names what was left out.
fn settings(config: Option<&toml::Value>) -> (String, Vec<String>) {
    let mut out = String::from("[profile.default]\n");
    let mut ignored = Vec::new();
    let tables = config.and_then(toml::Value::as_table);
    let profile = tables
        .and_then(|t| t.get("profile"))
        .and_then(|p| p.get("default"))
        .and_then(toml::Value::as_table);
    for (key, value) in profile.into_iter().flatten() {
        // Foundry accepts several spellings of a key, `viaIR` among them.
        let known = SETTINGS
            .iter()
            .find(|(name, _)| normalized_key(name) == normalized_key(key));
        match known.and_then(|(name, kind)| Some((name, setting(kind, value)?))) {
            Some((name, value)) => out.push_str(&format!("{name} = {value}\n")),
            None => ignored.push(clean(key)),
        }
    }
    for (key, value) in tables.into_iter().flatten() {
        match (key.as_str(), value.as_table()) {
            ("profile", Some(profiles)) => ignored.extend(
                profiles
                    .keys()
                    .filter(|k| *k != "default")
                    .map(|k| format!("profile.{}", clean(k))),
            ),
            // These never change what a test does.
            ("fmt" | "doc" | "lint" | "etherscan", _) => {}
            _ => ignored.push(clean(key)),
        }
    }
    (out, ignored)
}

/// The value as TOML, or `None` when it is not of the expected kind.
fn setting(kind: &Setting, value: &toml::Value) -> Option<String> {
    // A JSON string without control characters is also a TOML basic string.
    let quote = |s: &str| serde_json::to_string(s).ok();
    let text = |v: &toml::Value| {
        let s = v.as_str()?;
        (s.len() <= 1000 && !s.chars().any(char::is_control)).then(|| s.to_string())
    };
    let path = |v: &toml::Value| {
        let s = text(v)?;
        let inside = Path::new(&s)
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir));
        (inside && !s.contains(['\\', ':'])).then_some(s)
    };
    let word = |s: &str| {
        !s.is_empty() && s.len() <= 80 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    let list = |each: &dyn Fn(&toml::Value) -> Option<String>| {
        let items: Option<Vec<String>> =
            value.as_array()?.iter().map(|v| quote(&each(v)?)).collect();
        Some(format!("[{}]", items?.join(", ")))
    };
    match kind {
        Setting::Flag => value.as_bool().map(|b| b.to_string()),
        Setting::Number => match value.as_integer() {
            Some(n) => Some(n.to_string()),
            None => value.as_str().filter(|s| word(s)).and_then(quote),
        },
        Setting::Word => value.as_str().filter(|s| word(s)).and_then(quote),
        Setting::Version => value.as_str().filter(|s| is_version(s)).and_then(quote),
        Setting::Path => quote(&path(value)?),
        Setting::Paths => list(&path),
        Setting::Texts => list(&text),
    }
}

/// Exactly `major.minor.patch`.
fn is_version(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| (1..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Foundry also reads settings from `forge-config:` comments. Only the fuzz and
/// invariant limits are accepted there; any other one is refused, because the
/// PoC would be choosing how it is run.
fn refuse_inline_config(dir: &Path, root: &Path) -> Result<(), VerifyError> {
    const PREFIX: &str = "forge-config:";
    let fail = |path: &Path, e: std::io::Error| VerifyError(format!("{}: {e}", display_path(path)));
    for entry in std::fs::read_dir(dir).map_err(|e| fail(dir, e))? {
        let entry = entry.map_err(|e| fail(dir, e))?;
        let path = entry.path();
        if entry.file_type().map_err(|e| fail(&path, e))?.is_dir() {
            refuse_inline_config(&path, root)?;
            continue;
        }
        let bytes = std::fs::read(&path).map_err(|e| fail(&path, e))?;
        if !bytes.windows(PREFIX.len()).any(|w| w == PREFIX.as_bytes()) {
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        for (number, line) in text.split(['\n', '\r']).enumerate() {
            if let Some((_, setting)) = line.split_once(PREFIX)
                && !is_limit(setting)
            {
                let shown = path.strip_prefix(root).unwrap_or(&path);
                return Err(VerifyError(format!(
                    "{}:{}: the comment `{PREFIX}{}` changes how the PoC is run. trace accepts only \
                     fuzz and invariant limits there; remove it and run again",
                    clean(&shown.to_string_lossy().replace('\\', "/")),
                    number + 1,
                    clean(setting)
                )));
            }
        }
    }
    Ok(())
}

/// `default.fuzz.runs = 500`, with an optional end of comment.
fn is_limit(text: &str) -> bool {
    let text = text.trim();
    let text = text.strip_suffix("*/").unwrap_or(text).trim();
    let Some((key, value)) = text.split_once('=') else {
        return false;
    };
    let word = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    };
    let value = value.trim();
    let parts: Vec<&str> = key.trim().split('.').collect();
    let simple = matches!(value, "true" | "false")
        || !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit() || b == b'_');
    simple
        && matches!(parts.as_slice(), [profile, "fuzz" | "invariant", name] if word(profile) && word(name))
}

/// The contracts forge compiled. The directory was written inside the
/// container, so links are not followed and the amount read is bounded.
fn artifacts(out: &Path) -> Result<Vec<Artifact>, VerifyError> {
    let fail = |path: &Path, e: std::io::Error| VerifyError(format!("{}: {e}", display_path(path)));
    let mut found = Vec::new();
    let (mut files, mut bytes) = (0, 0);
    let mut dirs = vec![(out.to_path_buf(), 0)];
    while let Some((dir, depth)) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).map_err(|e| fail(&dir, e))? {
            let entry = entry.map_err(|e| fail(&dir, e))?;
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).map_err(|e| fail(&path, e))?;
            if meta.is_dir() && depth < 8 && entry.file_name() != "build-info" {
                dirs.push((path, depth + 1));
            } else if meta.is_file() && path.extension().is_some_and(|e| e == "json") {
                files += 1;
                bytes += meta.len();
                if files > MAX_ARTIFACTS
                    || bytes > MAX_ARTIFACTS_BYTES
                    || meta.len() > MAX_ARTIFACT_BYTES
                {
                    return Err(VerifyError(
                        "the compiler output is larger than trace reads; there is no result".into(),
                    ));
                }
                let text = std::fs::read(&path).map_err(|e| fail(&path, e))?;
                found.extend(Artifact::from_json(&String::from_utf8_lossy(&text)));
            }
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn written(config: &str) -> (String, Vec<String>) {
        settings(Some(&toml::from_str(config).unwrap()))
    }

    #[test]
    fn only_listed_settings_reach_forge() {
        let (config, ignored) = written(
            r#"
            [profile.default]
            src = "contracts"
            libs = ["lib", "vendor"]
            remappings = ["@oz/=lib/oz/"]
            solc = "0.8.30"
            viaIR = true
            optimizer_runs = 200
            sender = "0x00000000000000000000000000000000000a11ce"
            ffi = true
            fs_permissions = [{ access = "read-write", path = "/" }]
            something_new = 1
            [profile.ci]
            ffi = true
            [rpc_endpoints]
            mainnet = "https://example.invalid"
            [fmt]
            line_length = 100
            "#,
        );
        assert_eq!(
            config.lines().collect::<std::collections::BTreeSet<_>>(),
            [
                "[profile.default]",
                "src = \"contracts\"",
                "libs = [\"lib\", \"vendor\"]",
                "remappings = [\"@oz/=lib/oz/\"]",
                "solc = \"0.8.30\"",
                "via_ir = true",
                "optimizer_runs = 200",
                "sender = \"0x00000000000000000000000000000000000a11ce\"",
            ]
            .into()
        );
        let ignored: std::collections::BTreeSet<_> = ignored.iter().map(String::as_str).collect();
        assert_eq!(
            ignored,
            [
                "ffi",
                "fs_permissions",
                "something_new",
                "profile.ci",
                "rpc_endpoints"
            ]
            .into()
        );
        assert_eq!(settings(None).0, "[profile.default]\n");
    }

    #[test]
    fn a_setting_of_the_wrong_kind_is_left_out() {
        for line in [
            "src = \"../elsewhere\"",
            "src = \"/etc\"",
            "libs = [\"lib\", \"../../x\"]",
            "solc = \"latest\"",
            "solc = \"0.8\"",
            "optimizer = \"yes\"",
            "evm_version = \"cancun\\nffi = true\"",
            "remappings = [\"a=b\\nffi = true\"]",
        ] {
            let (config, ignored) = written(&format!("[profile.default]\n{line}"));
            assert_eq!(config, "[profile.default]\n", "{line}");
            assert_eq!(ignored.len(), 1, "{line}");
        }
    }

    #[test]
    fn comments_may_set_limits_only() {
        for ok in [
            " default.fuzz.runs = 500",
            " ci.invariant.fail_on_revert = true */",
            "default.fuzz.max-test-rejects=1_000",
        ] {
            assert!(is_limit(ok), "{ok}");
        }
        for bad in [
            " default.ffi = true",
            " default.isolate = true",
            " default.fuzz.runs = 1\", x = 2",
            " default.fuzz.failure_persist_dir = \"/out\"",
            " default.\"fuzz\".runs = 1",
            " default.fuzz = { runs = 1 }",
            "",
        ] {
            assert!(!is_limit(bad), "{bad}");
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("test")).unwrap();
        let file = dir.path().join("test/A.t.sol");
        std::fs::write(&file, "/// forge-config: default.fuzz.runs = 5\n").unwrap();
        refuse_inline_config(dir.path(), dir.path()).unwrap();
        std::fs::write(&file, "\n/// forge-config: default.isolate = true\n").unwrap();
        let e = refuse_inline_config(dir.path(), dir.path()).unwrap_err().0;
        assert!(e.starts_with("test/A.t.sol:2: "), "{e}");
    }

    #[test]
    fn the_container_is_locked_down() {
        let args = run_args(
            "n",
            Path::new("/tmp/p"),
            Path::new("/tmp/o"),
            "image",
            Some("1000:1000".into()),
        )
        .unwrap();
        let args: Vec<&str> = args.iter().map(|a| a.to_str().unwrap()).collect();
        for wanted in [
            "--pull=never",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user=1000:1000",
            "type=bind,source=/tmp/p,target=/project,readonly",
            "type=bind,source=/tmp/o,target=/out",
        ] {
            assert!(args.contains(&wanted), "{wanted} is missing: {args:?}");
        }
        assert_eq!(args.iter().filter(|a| **a == "--mount").count(), 2);
        assert_eq!(args.last(), Some(&"image"));
        assert!(run_args("n", Path::new("/a,b"), Path::new("/o"), "i", None).is_err());
    }

    #[test]
    fn the_poc_has_to_be_one_file_in_the_project() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("test")).unwrap();
        for name in ["A.t.sol", "[b].t.sol"] {
            std::fs::write(dir.path().join("test").join(name), "").unwrap();
        }
        let path = |p: &str| poc_path(Path::new(p), dir.path());
        assert_eq!(path("./test/A.t.sol").unwrap(), "test/A.t.sol");
        let absolute = dir.path().join("test").join("A.t.sol");
        assert_eq!(poc_path(&absolute, dir.path()).unwrap(), "test/A.t.sol");
        for bad in [
            "test/B.t.sol",
            "test/[b].t.sol",
            "test",
            "test/../test/A.t.sol",
        ] {
            assert!(path(bad).is_err(), "{bad}");
        }
    }
}
