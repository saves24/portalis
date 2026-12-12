//! Reports whether a recipe check can run.

mod run;

pub use run::run;

#[cfg(test)]
use crate::build::BuildOutcome;
#[cfg(test)]
use crate::paths::Paths;
#[cfg(test)]
use crate::recipe::Recipe;

#[cfg(test)]
mod no_image_tests {
    use super::*;
    use crate::recipe::BuildManifest;

    #[test]
    fn a_required_check_without_an_image_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = Paths::at(dir.path());
        let store = paths.store().join("checkpkg-1.0-deadbeef");
        let text = "package.name = checkpkg\npackage.version = 1.0\nsource.file = checkpkg.tar\nsource.sha256 = 0000000000000000000000000000000000000000000000000000000000000000\nbuild.system = custom\ninstall.prefix = /usr\ncheck.command = true\ncheck.required = true\n";
        let recipe = Recipe::parse(text).expect("recipe");
        let outcome = BuildOutcome {
            store_path: store,
            manifest: BuildManifest {
                patches: Vec::new(),
                name: "checkpkg".into(),
                version: "1.0".into(),
                recipe_sha256: "0".repeat(64),
                source_sha256: "0".repeat(64),
                archive_sha256: String::new(),
                cflags: String::new(),
                rustflags: String::new(),
                rpath: Vec::new(),
                network: false,
                writable: Vec::new(),
                read: Vec::new(),
                confinement: "bubblewrap".into(),
                check_command: None,
                check_timeout: None,
                check_required: None,
                files: Vec::new(),
                dirs: Vec::new(),
            },
            log_path: paths.state_dir().join("build.log"),
        };
        let error =
            run(&recipe, &outcome, &paths, &[]).expect_err("a required check ran without an image");
        assert!(
            format!("{error}").contains("checks are not available in this build"),
            "{error}"
        );
    }
}
