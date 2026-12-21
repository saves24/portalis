use super::recipes::{basic_source_recipe, parse_generated_recipe};
use super::*;

fn automatic_recipe_for(marker: &str) -> recipe::Recipe {
    let sha = "a".repeat(64);
    let derived = derive::Derived {
        recipe: recipe::Recipe::parse(&format!(
            "package.name = sample\npackage.version = 1.0\nsource.file = sample-1.0.tar.gz\nsource.sha256 = {sha}\n"
        ))
        .expect("base build configuration"),
        payload: std::path::PathBuf::from("sample-1.0.tar.gz"),
        temporary: false,
        work: std::path::PathBuf::new(),
        source_like: Some(marker.to_string()),
        prebuilt_like: false,
        deb_depends: Vec::new(),
        deb_maintainer_scripts: Vec::new(),
    };
    let text = basic_source_recipe(&derived, "sample-1.0.tar.gz", &sha).expect("recipe text");
    let (recipe, path) = parse_generated_recipe(&text, "sample-1.0.tar.gz").expect("recipe");
    assert_eq!(path, std::path::PathBuf::from("<automatic>"));
    recipe
}

#[test]
fn source_markers_select_the_matching_build_system() {
    for (marker, system) in [
        ("configure", "autotools"),
        ("configure.ac", "autotools"),
        ("meson.build", "meson"),
        ("Cargo.toml", "cargo"),
        ("Makefile", "custom"),
    ] {
        let recipe = automatic_recipe_for(marker);
        assert_eq!(recipe.build.system, system, "marker {marker}");
        assert_eq!(recipe.install.prefix, "/usr", "marker {marker}");
        assert_eq!(recipe.package.name, "sample");
        assert_eq!(recipe.package.version, "1.0");
        if marker == "Makefile" {
            assert_eq!(recipe.build.args, vec!["make", "make install"]);
        }
    }
}

#[test]
fn numeric_prereleases_sort_before_the_release() {
    use std::cmp::Ordering;
    assert_eq!(compare_versions("1.0-rc1", "1.0"), Some(Ordering::Less));
    assert_eq!(compare_versions("1.0-1", "1.0"), Some(Ordering::Greater));
    assert_eq!(
        compare_versions("1.0+deb12u1", "1.0"),
        Some(Ordering::Greater)
    );
    assert_eq!(compare_versions("1.0.1", "1.0"), Some(Ordering::Greater));
}
