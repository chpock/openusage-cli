use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Repo {
    dir: tempfile::TempDir,
}

impl Repo {
    fn new() -> Self {
        let repo = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        fs::create_dir_all(repo.path().join("dist/scripts")).unwrap();
        for file in ["Makefile", "dist/scripts/release-notes.sh"] {
            fs::copy(root.join(file), repo.path().join(file)).unwrap();
        }
        repo.git(&["init", "--quiet", "--template="]);
        repo
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn run(&self, program: &str, args: &[&str]) -> Output {
        Command::new(program)
            .args(args)
            .current_dir(self.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", self.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("LC_ALL", "C")
            .output()
            .unwrap()
    }

    fn git(&self, args: &[&str]) -> String {
        let result = self.run("git", args);
        assert!(result.status.success(), "git {args:?}: {result:?}");
        String::from_utf8(result.stdout).unwrap()
    }

    fn set_changelog(&self, contents: &str) -> PathBuf {
        let path = self.path().join("CHANGELOG.md");
        fs::write(&path, contents).unwrap();
        path
    }

    fn commit_changelog(&self, contents: &str) {
        self.set_changelog(contents);
        self.git(&["add", "CHANGELOG.md"]);
        self.git(&[
            "-c",
            "user.name=Release Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "--quiet",
            "-m",
            "Prepare notes",
        ]);
    }

    fn notes(&self, tag: &str) -> Output {
        self.run("bash", &["dist/scripts/release-notes.sh", tag])
    }
}

#[test]
fn release_notes_use_only_the_exact_committed_version_section() {
    let repo = Repo::new();
    let expected = "\n### Added\n\n- User-visible feature.\n\n  More detail.\n\n### Fixed\n\n- User-visible fix.\n\n";
    repo.commit_changelog(&format!(
        "# Changelog\n\n## Unreleased\n\n- Next release only.\n\n## v1.2.30\n\n- Different release.\n\n## v1.2.3\n{expected}## v1.2.2\n\n- Earlier release.\n"
    ));
    repo.set_changelog("## v1.2.3\n\n- Uncommitted replacement.\n");
    let output = repo.notes("v1.2.3");
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);
}

#[test]
fn release_notes_accept_issue_references_as_note_text() {
    let repo = Repo::new();
    repo.commit_changelog("## v1.2.3\n\n#123 restores provider quota.\n");
    let output = repo.notes("v1.2.3");
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"\n#123 restores provider quota.\n");
}

#[test]
fn fenced_examples_preserve_literal_comments_and_release_headings() {
    let repo = Repo::new();
    let body = "\n- Example markup.\n\n````html\n<!-- literal\n```\n## v1.2.3\n````\n\n~~~html\n<!-- literal\n~~~\n";
    repo.commit_changelog(&format!("## v1.2.3\n{body}## v1.2.2\n\n- Older release.\n"));
    let output = repo.notes("v1.2.3");
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8(output.stdout).unwrap(), body);
}

#[test]
fn misleading_markup_in_comments_does_not_change_release_boundaries() {
    let repo = Repo::new();
    let body = "\n- Actual change.\n\n<!--\n## v1.2.3\n```text\n-->\n";
    repo.commit_changelog(&format!(
        "## Unreleased\n\n<!--\n```text\n## v1.2.3\n-->\n\n## v1.2.3\n{body}## v1.2.2\n\n- Earlier release.\n"
    ));
    let output = repo.notes("v1.2.3");
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8(output.stdout).unwrap(), body);
}

#[test]
fn release_notes_refuse_missing_empty_and_duplicate_sections() {
    let repo = Repo::new();
    for contents in [
        "## Unreleased\n\n- Pending change.\n",
        "## v1.2.3\n\n### Fixed\n\n## v1.2.2\n\n- Earlier change.\n",
        "## v1.2.3\n\n<!-- TODO -->\n",
        "## v1.2.3\n\n<!-- TODO\nwrite notes here\n-->\n",
        "## v1.2.3\n\n- Visible change.\n<!-- Unclosed comment\n## v1.2.2\n- Earlier change.\n",
        "## v1.2.3\n\n- Visible change.\n```html\n<!-- Literal comment\n",
        "## v1.2.3\n\n- First.\n\n## v1.2.3\n\n- Second.\n",
    ] {
        repo.commit_changelog(contents);
        let output = repo.notes("v1.2.3");
        assert!(!output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("v1.2.3"));
    }
}

#[test]
fn release_tag_requires_notes_in_head_before_creating_a_tag() {
    let repo = Repo::new();
    repo.commit_changelog("## Unreleased\n");
    let notes = "## Unreleased\n\n## v1.2.3\n\nNo user-visible changes.\n";
    repo.set_changelog(notes);
    repo.git(&["add", "CHANGELOG.md"]);
    for target in ["changelog-check", "release-tag"] {
        let output = repo.run("make", &[target, "VERSION=1.2.3"]);
        assert!(!output.status.success(), "{output:?}");
        assert!(repo.git(&["tag", "--list"]).is_empty());
    }
    repo.commit_changelog(notes);
    let output = repo.run("make", &["changelog-check", "VERSION=1.2.3"]);
    assert!(output.status.success(), "{output:?}");
    assert!(repo.git(&["tag", "--list"]).is_empty());
    let output = repo.run("make", &["release-tag", "VERSION=1.2.3"]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        repo.git(&["rev-parse", "refs/tags/v1.2.3"]),
        repo.git(&["rev-parse", "HEAD"])
    );
}
