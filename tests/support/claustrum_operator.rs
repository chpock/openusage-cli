use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

pub struct Operator {
    pub binary: PathBuf,
    pub arguments: PathBuf,
}

impl Operator {
    pub fn install(root: &Path) -> Self {
        let directory = root.join("operator-bin");
        fs::create_dir_all(&directory).unwrap();
        let binary = directory.join("ck");
        fs::write(&binary, "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$OPENUSAGE_TEST_CK_ARGS\"\n[ -f \"$OPENUSAGE_TEST_TOKEN\" ] || exit 91\nprintf 'sensitive-operator-output'\nprintf 'sensitive-operator-output' >&2\nexit \"${OPENUSAGE_TEST_CK_EXIT:-0}\"\n").unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
        Self {
            binary,
            arguments: root.join("operator-arguments"),
        }
    }

    pub fn configure(&self, command: &mut Command, token_file: &Path) {
        command
            .env("PATH", self.binary.parent().unwrap())
            .env("OPENUSAGE_TEST_CK_ARGS", &self.arguments)
            .env("OPENUSAGE_TEST_TOKEN", token_file);
    }
}
