#[cfg(test)]
mod tests {
    use super::*;

    fn project(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (name, text) in files {
            let path = dir.path().join("project").join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        dir
    }

    fn copied(dir: &tempfile::TempDir) -> Vec<String> {
        fn list(dir: &Path, under: &str, out: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let name = format!("{under}{}", entry.file_name().to_string_lossy());
                if entry.file_type().unwrap().is_dir() {
                    out.push(format!("{name}/"));
                    list(&entry.path(), &format!("{name}/"), out);
                } else {
                    assert!(entry.file_type().unwrap().is_file(), "{name}");
                    out.push(name);
                }
            }
        }
        let to = dir.path().join("copy");
        copy_project(&dir.path().join("project"), &to).unwrap();
        let mut out = Vec::new();
        list(&to, "", &mut out);
        out.retain(|name| !name.ends_with('/') || name.starts_with("node_modules/"));
        out.sort();
        out
    }

    fn link(dir: &tempfile::TempDir, target: &str, link: &str) -> bool {
        let link = dir.path().join("project").join(link);
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(target, &link);
        #[cfg(windows)]
        let made = {
            let target = target.replace('/', "\\");
            if link.parent().unwrap().join(&target).is_dir() {
                std::os::windows::fs::symlink_dir(target, &link)
            } else {
                std::os::windows::fs::symlink_file(target, &link)
            }
        };
        if made.is_err() {
            eprintln!("symlinks cannot be created here; the symlink test is skipped");
        }
        made.is_ok()
    }

    #[test]
    fn npm_packages_are_copied_without_what_solidity_cannot_import() {
        let dir = project(&[
            ("src/A.sol", ""),
            ("README.md", ""),
            ("out/A.json", ""),
            (".env", "KEY=1"),
            ("node_modules/@oz/contracts/token/ERC20.sol", ""),
            ("node_modules/@oz/contracts/package.json", ""),
            ("node_modules/@oz/contracts/target/T.sol", ""),
            ("node_modules/forge-std/remappings.txt", ""),
            ("node_modules/forge-std/foundry.toml", ""),
            ("node_modules/hardhat/index.d.ts", "// forge-config: x"),
            ("node_modules/.bin/run.sol", ""),
            ("lib/dep/node_modules/solady/S.sol", ""),
        ]);
        assert_eq!(
            copied(&dir),
            [
                "README.md",
                "lib/dep/node_modules/solady/S.sol",
                "node_modules/@oz/",
                "node_modules/@oz/contracts/",
                "node_modules/@oz/contracts/target/",
                "node_modules/@oz/contracts/target/T.sol",
                "node_modules/@oz/contracts/token/",
                "node_modules/@oz/contracts/token/ERC20.sol",
                "node_modules/forge-std/",
                "node_modules/forge-std/foundry.toml",
                "node_modules/forge-std/remappings.txt",
                "src/A.sol",
            ]
        );
    }

    #[test]
    fn a_link_inside_the_project_is_copied_as_what_it_points_to() {
        let dir = project(&[
            ("lib/utils/src/strings.sol", "library strings {}"),
            ("node_modules/.pnpm/oz@5/node_modules/oz/T.sol", ""),
        ]);
        if !link(&dir, "src/strings.sol", "lib/utils/strings.sol")
            || !link(&dir, ".pnpm/oz@5/node_modules/oz", "node_modules/oz")
        {
            return;
        }
        assert_eq!(
            copied(&dir),
            [
                "lib/utils/src/strings.sol",
                "lib/utils/strings.sol",
                "node_modules/oz/",
                "node_modules/oz/T.sol",
            ]
        );
        let text = std::fs::read_to_string(dir.path().join("copy/lib/utils/strings.sol"));
        assert_eq!(text.unwrap(), "library strings {}");
    }

    #[test]
    fn a_link_out_of_the_project_or_to_a_hidden_file_is_not_copied() {
        let dir = project(&[
            ("src/A.sol", ""),
            (".env", "KEY=1"),
            (".git/config", ""),
            ("../outside/secret.txt", ""),
            ("../project-two/B.sol", ""),
        ]);
        for (target, name) in [
            ("../../outside/secret.txt", "src/secret.sol"),
            ("../../outside", "src/outside"),
            ("../../project-two", "src/two"),
            ("../.env", "src/env.sol"),
            ("../.git", "src/git"),
            ("missing.sol", "src/dangling.sol"),
        ] {
            if !link(&dir, target, name) {
                return;
            }
        }
        assert_eq!(copied(&dir), ["src/A.sol"]);
    }

    #[test]
    fn links_in_a_circle_end() {
        let dir = project(&[("a/A.sol", ""), ("b/B.sol", "")]);
        if !link(&dir, "../b", "a/to_b")
            || !link(&dir, "../a", "b/to_a")
            || !link(&dir, "..", "a/up")
        {
            return;
        }
        let names = copied(&dir);
        assert!(names.contains(&"a/to_b/B.sol".to_string()), "{names:?}");
        assert!(names.contains(&"b/to_a/A.sol".to_string()), "{names:?}");
        assert!(names.len() < 20, "{names:?}");
    }

    #[test]
    fn a_tree_over_a_limit_is_refused() {
        let dir = project(&[
            ("a/A.sol", "12345"),
            ("a/B.sol", "12345"),
            ("b/c/C.sol", ""),
        ]);
        let within = Limits {
            files: 3,
            bytes: 10,
            dirs: 4,
            depth: 3,
        };
        let copy = |limits: Limits| {
            let to = tempfile::tempdir().unwrap();
            copy_within(&dir.path().join("project"), to.path(), limits)
        };
        copy(within).unwrap();
        for (limits, reason) in [
            (Limits { files: 2, ..within }, "more than 2 files"),
            (Limits { bytes: 9, ..within }, "larger than 9 bytes"),
            (Limits { dirs: 3, ..within }, "more than 3 directories"),
            (Limits { depth: 2, ..within }, "2-level limit"),
        ] {
            let error = copy(limits).unwrap_err().0;
            assert!(error.contains(reason), "{error}");
        }
    }
}
