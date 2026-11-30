#![cfg(test)]
//
// The module declaration that pulls this file in is already gated, so this
// inner attribute changes nothing about what is compiled. It is here so the
// file says what it is on its own terms: several validators decide test
// context by looking for `cfg(test)` in the file they are reading.

//! Unit tests for [`never_task`](super).

use super::*;

/// The classifier decides which lines the apply may rewrite in a file this
/// tool does not own, so the boundary is pinned case by case. Widening
/// `Stock` to a line with a filter, a key or the `-A` spelling fails this
/// test, and so does narrowing detection until one of them reads as `None`.
#[test]
fn only_the_two_stock_spellings_are_stock() {
    for (line, expected) in [
        ("-a task,never", Some(NeverTaskLine::Stock)),
        ("-a never,task", Some(NeverTaskLine::Stock)),
        ("  -a  task,never  ", Some(NeverTaskLine::Stock)),
        (
            "-a task,never -F auid>=1000",
            Some(NeverTaskLine::Customised),
        ),
        ("-a never,task -k quiet", Some(NeverTaskLine::Customised)),
        ("-A task,never", Some(NeverTaskLine::Customised)),
        ("# -a task,never", None),
        ("-a exit,never", None),
        ("-a always,task", None),
        ("-D", None),
        ("", None),
    ] {
        assert_eq!(classify_never_task_line(line), expected, "line: {line:?}");
    }
}

/// Dropping a line, reordering two or losing the final newline fails this
/// test: the file belongs to the distribution and only one line of it is
/// this tool's business.
#[test]
fn the_rewrite_keeps_every_other_byte() {
    let rewritten = comment_out_stock_rules("## stock\n-D\n-a task,never\n")
        .expect("a stock line must produce a rewrite");

    assert_eq!(
        rewritten,
        format!("## stock\n-D\n{NEVER_TASK_DISABLED_MARKER}\n# -a task,never\n")
    );
}

/// A last line with no newline keeps having none, an indented line keeps its
/// indentation behind the `#`, and a rule that appears twice is commented out
/// twice. Stopping at the first match fails this test.
#[test]
fn the_rewrite_handles_a_last_line_with_no_newline_and_a_repeat() {
    let rewritten = comment_out_stock_rules("-a task,never\n-b 8192\n  -a never,task")
        .expect("two stock lines must produce a rewrite");

    assert_eq!(
        rewritten,
        format!(
            "{NEVER_TASK_DISABLED_MARKER}\n# -a task,never\n-b 8192\n\
             {NEVER_TASK_DISABLED_MARKER}\n#   -a never,task"
        )
    );
}

/// `None` is what stops the apply writing a file it has no reason to touch.
/// A customised rule is somebody's decision, and a file this tool already
/// edited must read as finished or every run would rewrite it.
#[test]
fn nothing_stock_means_nothing_to_write() {
    assert_eq!(
        comment_out_stock_rules("-D\n-a task,never -F uid=65534\n"),
        None
    );
    assert_eq!(
        comment_out_stock_rules(&format!("{NEVER_TASK_DISABLED_MARKER}\n# -a task,never\n")),
        None,
        "a second run must find nothing"
    );
}
