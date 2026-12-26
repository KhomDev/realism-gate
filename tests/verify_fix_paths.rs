use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PATCH: &str = "--- a/src/A.sol\n+++ b/src/A.sol\n@@ -1 +1 @@\n-contract A { uint x = 1; }\n+contract A { uint x = 2; }\n";

fn scratch(name: &str) -> PathBuf {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir =
        std::env::temp_dir().join(format!("rg-vf-paths-{name}-{}-{nanos}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let project = dir.join("project");
    std::fs::create_dir_all(project.join("test")).unwrap();
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::create_dir_all(project.join("patched")).unwrap();
    std::fs::create_dir_all(dir.join("home")).unwrap();
    std::fs::write(project.join("test/Poc.t.sol"), "contract Poc {}\n").unwrap();
    std::fs::write(project.join("src/A.sol"), "contract A { uint x = 1; }\n").unwrap();
    dir
}

fn fake_forge(dir: &Path) -> PathBuf {
    let marker = dir.join("forge-ran.txt");
    #[cfg(unix)]
    let path = {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join("forge-stand-in");
        std::fs::write(
            &p,
            format!(
                "#!/bin/sh\nprintf 'ran\\n' > '{}'\nif grep -q 'x = 2' \"$PWD/src/A.sol\" 2>/dev/null; then\n  printf '%s\\n' '{{\"t\":{{\"test_a\":{{\"success\":false}}}}}}'\n  exit 1\nfi\nprintf '%s\\n' '{{\"t\":{{\"test_a\":{{\"success\":true}}}}}}'\nexit 0\n",
                marker.display()
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&p, perms).unwrap();
        p
    };
    #[cfg(windows)]
    let path = {
        let p = dir.join("forge-stand-in.bat");
        std::fs::write(
            &p,
            format!(
                "@echo off\r\n> \"{}\" echo ran\r\nfindstr /C:\"x = 2\" \"src\\A.sol\" >nul 2>&1\r\nif %errorlevel%==0 (\r\n  echo {{\"t\":{{\"test_a\":{{\"success\":false}}}}}}\r\n  exit /b 1\r\n)\r\necho {{\"t\":{{\"test_a\":{{\"success\":true}}}}}}\r\nexit /b 0\r\n",
                marker.display()
            ),
        )
        .unwrap();
        p
    };
    path
}

fn run(project: &Path, args: &[&str]) -> Output {
    let home = project
        .parent()
        .expect("the scratch project has a parent")
        .join("home");
    Command::new(env!("CARGO_BIN_EXE_realism-gate"))
        .args(args)
        .current_dir(project)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env_remove("REALISM_GATE_SANDBOX")
        .output()
        .expect("binary runs")
}

#[test]
fn a_relative_patch_outside_the_root_is_resolved_from_the_caller_cwd() {
    let dir = scratch("patch");
    let project = dir.join("project");
    let patch = dir.join("fix.diff");
    std::fs::write(&patch, PATCH).unwrap();
    let forge = fake_forge(&dir);
    let forge_arg = forge.to_string_lossy().to_string();
    let out = run(
        &project,
        &[
            "verify-fix",
            "--sandbox",
            "--root",
            ".",
            "--poc",
            "test/Poc.t.sol",
            "--patch",
            "../fix.diff",
            "--forge",
            forge_arg.as_str(),
        ],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    // The PoC passes before the patch and fails after it: exit 0.
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(
        dir.join("forge-ran.txt").exists(),
        "forge never ran: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_relative_forge_with_a_separator_is_resolved_from_the_caller_cwd() {
    let dir = scratch("forge");
    let project = dir.join("project");
    let forge = fake_forge(&dir);
    let name = forge.file_name().unwrap().to_string_lossy().to_string();
    let forge_arg = format!("../{name}");
    let out = run(
        &project,
        &[
            "verify-fix",
            "--sandbox",
            "--root",
            ".",
            "--poc",
            "test/Poc.t.sol",
            "--patched",
            "patched",
            "--forge",
            forge_arg.as_str(),
        ],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    // Both sides pass, so the fix does not hold; the point is that the
    // relative forge path was found after the temp copy became the cwd.
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        dir.join("forge-ran.txt").exists(),
        "the relative forge was not found: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_patch_that_git_apply_check_refuses_never_starts_forge_or_touches_the_project() {
    let dir = scratch("bad-patch");
    let project = dir.join("project");
    let bad = dir.join("bad.diff");
    // The old-side context does not match `src/A.sol`, so `git apply --check`
    // must refuse before any file is written, and forge must never start.
    std::fs::write(
        &bad,
        "--- a/src/A.sol\n+++ b/src/A.sol\n@@ -1 +1 @@\n-contract A { uint x = 99; }\n+contract A { uint x = 2; }\n",
    )
    .unwrap();
    let forge = fake_forge(&dir);
    let forge_arg = forge.to_string_lossy().to_string();
    let bad_arg = bad.to_string_lossy().to_string();
    let out = run(
        &project,
        &[
            "verify-fix",
            "--sandbox",
            "--root",
            ".",
            "--poc",
            "test/Poc.t.sol",
            "--patch",
            bad_arg.as_str(),
            "--forge",
            forge_arg.as_str(),
        ],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("git apply"), "{stderr}");
    assert!(
        !dir.join("forge-ran.txt").exists(),
        "forge ran after a patch that did not apply"
    );
    let original = std::fs::read_to_string(project.join("src/A.sol")).unwrap();
    assert!(
        original.contains("x = 1"),
        "the project was modified: {original}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn verify_patch(dir: &Path, forge: &Path, extra_env: &[(&str, &Path)]) -> Output {
    let project = dir.join("project");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_realism-gate"));
    cmd.args(["verify-fix", "--sandbox", "--root", "."])
        .args(["--poc", "test/Poc.t.sol", "--patch", "../fix.diff"])
        .arg("--forge")
        .arg(forge)
        .current_dir(&project)
        .env("HOME", dir.join("home"))
        .env("USERPROFILE", dir.join("home"))
        .env_remove("REALISM_GATE_SANDBOX");
    for (key, value) in extra_env {
        cmd.env(key, value);
    }
    cmd.output().expect("binary runs")
}

#[test]
fn a_patch_reaches_the_copy_when_the_temp_directory_is_inside_a_repository() {
    let dir = scratch("temp-in-repo");
    let as_git_diff_writes_it = format!("diff --git a/src/A.sol b/src/A.sol\n{PATCH}");
    std::fs::write(dir.join("fix.diff"), as_git_diff_writes_it).unwrap();
    let forge = fake_forge(&dir);
    let repo = dir.join("repo");
    let temp = repo.join("tmp");
    std::fs::create_dir_all(&temp).unwrap();
    let init = Command::new("git")
        .args(["init", "-q"])
        .arg(&repo)
        .status()
        .unwrap();
    assert!(init.success());
    let temp_in_repo = [
        ("TMPDIR", temp.as_path()),
        ("TMP", temp.as_path()),
        ("TEMP", temp.as_path()),
    ];
    let git_dir = repo.join(".git");
    let from_a_git_hook = [("GIT_DIR", git_dir.as_path())];
    for env in [&temp_in_repo[..], &from_a_git_hook[..]] {
        let out = verify_patch(&dir, &forge, env);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{env:?}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn forge_that_fails_when_patched(dir: &Path, failing_test: &str) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join("forge-named");
        std::fs::write(
            &p,
            format!(
                "#!/bin/sh\nif grep -q 'x = 2' src/A.sol; then\n  printf '%s\\n' '{{\"t\":{{\"{failing_test}\":{{\"status\":\"Failure\"}}}}}}'\n  exit 1\nfi\nprintf '%s\\n' '{{\"t\":{{\"test_a()\":{{\"status\":\"Success\"}}}}}}'\n"
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&p, perms).unwrap();
        p
    }
    #[cfg(windows)]
    {
        let p = dir.join("forge-named.bat");
        std::fs::write(
            &p,
            format!(
                "@echo off\r\nfindstr /C:\"x = 2\" \"src\\A.sol\" >nul 2>&1\r\nif %errorlevel%==0 goto patched\r\necho {{\"t\":{{\"test_a()\":{{\"status\":\"Success\"}}}}}}\r\nexit /b 0\r\n:patched\r\necho {{\"t\":{{\"{failing_test}\":{{\"status\":\"Failure\"}}}}}}\r\nexit /b 1\r\n"
            ),
        )
        .unwrap();
        p
    }
}

#[test]
fn a_patch_that_only_breaks_the_set_up_is_no_verdict_and_a_failed_poc_is_named() {
    let dir = scratch("set-up");
    std::fs::write(dir.join("fix.diff"), PATCH).unwrap();
    for set_up in ["setUp()", "constructor()"] {
        let out = verify_patch(&dir, &forge_that_fails_when_patched(&dir, set_up), &[]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{set_up}: {stderr}");
        assert!(
            stderr.contains(set_up) && stderr.contains("did not run"),
            "{stderr}"
        );
    }
    let out = verify_patch(&dir, &forge_that_fails_when_patched(&dir, "test_a()"), &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("): test_a()"), "{stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_patch_or_a_patched_tree_that_changes_the_poc_is_refused_before_forge_runs() {
    let dir = scratch("changed-poc");
    let project = dir.join("project");
    let forge = fake_forge(&dir);
    std::fs::write(
        dir.join("fix.diff"),
        format!(
            "{PATCH}--- a/test/Poc.t.sol\n+++ b/test/Poc.t.sol\n@@ -1 +1 @@\n-contract Poc {{}}\n+contract Poc {{ uint broken; }}\n"
        ),
    )
    .unwrap();
    let patched = project.join("patched");
    std::fs::create_dir_all(patched.join("test")).unwrap();
    std::fs::create_dir_all(patched.join("src")).unwrap();
    std::fs::write(patched.join("src/A.sol"), "contract A { uint x = 2; }\n").unwrap();
    let forge_arg = forge.to_string_lossy().to_string();
    let with_patched_tree = || {
        run(
            &project,
            &[
                "verify-fix",
                "--sandbox",
                "--poc",
                "test/Poc.t.sol",
                "--patched",
                "patched",
                "--forge",
                &forge_arg,
            ],
        )
    };

    std::fs::write(
        patched.join("test/Poc.t.sol"),
        "contract Poc { uint broken; }\n",
    )
    .unwrap();
    for out in [verify_patch(&dir, &forge, &[]), with_patched_tree()] {
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{stderr}");
        assert!(stderr.contains("must not change the PoC"), "{stderr}");
        assert!(!dir.join("forge-ran.txt").exists());
    }

    std::fs::write(patched.join("test/Poc.t.sol"), "contract Poc {}\r\n").unwrap();
    let out = with_patched_tree();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "line endings: {stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}
