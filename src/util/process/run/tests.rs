use super::rewrite_workspace;

#[test]
fn a_workspace_path_is_rewritten_on_component_boundaries() {
    assert_eq!(rewrite_workspace("/x/work", "/x/work"), "/build");
    assert_eq!(
        rewrite_workspace("/x/work/include/lib.h", "/x/work"),
        "/build/include/lib.h"
    );
    assert_eq!(
        rewrite_workspace("--prefix=/x/work", "/x/work"),
        "--prefix=/build"
    );
    assert_eq!(
        rewrite_workspace("-I/x/work/include", "/x/work"),
        "-I/build/include"
    );
    assert_eq!(
        rewrite_workspace("PATH=/x/work/bin:/usr/bin", "/x/work"),
        "PATH=/build/bin:/usr/bin"
    );
}

#[test]
fn a_workspace_name_that_only_shares_a_prefix_is_not_rewritten() {
    assert_eq!(
        rewrite_workspace("/x/work2/file", "/x/work"),
        "/x/work2/file"
    );
    assert_eq!(
        rewrite_workspace("/x/work-extra/file", "/x/work"),
        "/x/work-extra/file"
    );
    assert_eq!(
        rewrite_workspace("prefix/x/work/file", "/x/work"),
        "prefix/x/work/file"
    );
}
