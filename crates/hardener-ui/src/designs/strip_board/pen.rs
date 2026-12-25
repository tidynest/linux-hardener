//! The blue pen: Values and reasons written onto a strip by hand.
//!
//! Every character is one short stroke path, ten units tall from cap height
//! to baseline. A text with a character the pen cannot write is set in type
//! instead, so nothing the scan reported is ever dropped.

use leptos::prelude::*;

/// Longest text the pen writes. More than this is quicker to read in type.
const LONGEST: usize = 140;

/// Longest single word. The pen does not break words, so a path is typed.
const LONGEST_WORD: usize = 20;

/// Units from the top of a line to the bottom, descenders included.
const LINE: f32 = 15.5;

/// One character on the line: Where it starts, how much it leans, its path.
#[derive(Clone, Debug, PartialEq)]
pub struct Stroke {
    pub x: f32,
    pub y: f32,
    pub lean: f32,
    pub path: &'static str,
}

/// One written word. Words wrap like type, so each is its own drawing.
#[derive(Clone, Debug, PartialEq)]
pub struct Word {
    pub width: f32,
    pub strokes: Vec<Stroke>,
}

/// Lays a text out as pen strokes. `None` when it is empty, too long,
/// has a word too long for one line, or holds a character the pen has no stroke for.
pub fn write(text: &str) -> Option<Vec<Word>> {
    if text.trim().is_empty() || text.chars().count() > LONGEST {
        return None;
    }
    text.split_whitespace()
        .map(|word| (word.chars().count() <= LONGEST_WORD).then(|| write_word(word))?)
        .collect()
}

fn write_word(word: &str) -> Option<Word> {
    let mut x = 1.0;
    let mut strokes = Vec::new();
    for (i, c) in word.chars().enumerate() {
        let (path, advance) = glyph(c)?;
        // A fixed wobble per character, so no two letters line up exactly.
        let wobble = ((i as u32 * 37 + c as u32 * 13) % 7) as f32 - 3.0;
        strokes.push(Stroke {
            x,
            y: 1.5 + wobble * 0.12,
            lean: wobble * 0.9,
            path,
        });
        x += advance;
    }
    Some(Word { width: x, strokes })
}

/// The strokes alone, for a place that already says the text in type.
pub fn strokes(text: &str) -> Option<AnyView> {
    let words = write(text)?;
    Some(
        view! {
            <span class="sb-pen" aria-hidden="true">
                {words.into_iter().map(word_view).collect::<Vec<_>>()}
            </span>
        }
        .into_any(),
    )
}

/// A text in pen, with the same text beside it for a screen reader. Falls back
/// to type when the pen cannot write it.
pub fn written(text: &str) -> AnyView {
    match strokes(text) {
        Some(drawn) => view! {
            <span class="sb-written"><span class="sr-only">{text.to_string()}</span>{drawn}</span>
        }
        .into_any(),
        None => view! { <span class="sb-typed">{text.to_string()}</span> }.into_any(),
    }
}

/// An old value with a pen line through it. One stroke cannot cross out a value
/// that wraps, so a long one has every line struck by the stylesheet.
pub fn struck(value: &str) -> impl IntoView {
    let long = value.chars().count() > LONGEST_WORD;
    view! {
        <span class="sb-struck" class:sb-struck-long=long>
            <span class="sr-only">"was "</span>
            <span class="sb-struck-value">{value.to_string()}</span>
            <svg viewBox="0 0 100 20" preserveAspectRatio="none" aria-hidden="true">
                <path vector-effect="non-scaling-stroke" d="M0 17Q45 11 100 3"/>
            </svg>
        </span>
    }
}

fn word_view(word: Word) -> impl IntoView {
    view! {
        <svg
            viewBox=format!("0 0 {:.1} {LINE}", word.width)
            style:width=format!("{:.2}em", word.width / LINE * 1.45)
        >
            {word
                .strokes
                .into_iter()
                .map(|s| view! {
                    <path
                        transform=format!("translate({:.1} {:.2}) rotate({:.1})", s.x, s.y, s.lean)
                        d=s.path
                    />
                })
                .collect::<Vec<_>>()}
        </svg>
    }
}

/// The path of one character and how far the pen moves on after it.
fn glyph(c: char) -> Option<(&'static str, f32)> {
    Some(match c {
        'a' => ("M5 5Q1 4 1 7.5Q1 10 3 10Q5 9.5 5 5Q5 9 6 10", 7.0),
        'b' => ("M1 0L1 10Q5 10.5 5 7Q4.5 4.5 1 6.5", 6.4),
        'c' => ("M5 5Q1 4 1 7.5Q1 10.6 5 9.4", 6.0),
        'd' => ("M5 5.5Q1 4 1 7.5Q1 10 3 10Q5 9.5 5.2 0Q5 8 6 10", 7.0),
        'e' => (
            "M1 7.5Q5 7.5 5 6Q4.5 4.3 3 4.5Q1 5 1 7.5Q1.2 10.6 5 9.4",
            6.0,
        ),
        'f' => ("M5 1Q2.5-.5 2.5 4L2.3 10M.5 5L4.5 4.7", 5.0),
        'g' => (
            "M5 5Q1 4 1 7.2Q1.2 9.5 3 9.3Q5 9 5 5L5 11Q4.5 14 1 12.5",
            6.5,
        ),
        'h' => ("M1 0L1 10M1 7Q3 4 4.5 5.5Q5 7 5 10", 6.5),
        'i' => ("M1 5L1.2 10M1.2 2L1.3 2.5", 3.0),
        'j' => ("M2 5L2 11Q1.5 14-.5 12.5M2 2L2.1 2.5", 4.0),
        'k' => ("M1 0L1 10M4.8 4.5L1 7.5L5 10", 6.0),
        'l' => ("M1 0L1 9Q1.3 10 2.3 9.8", 3.3),
        'm' => (
            "M1 5L1 10M1 7Q2.5 4 3.8 5.5L4 10M4 7Q5.5 4 7 5.5L7.2 10",
            8.6,
        ),
        'n' => ("M1 5L1 10M1 7Q3 4 4.5 5.5Q5 7 5 10", 6.5),
        'o' => (
            "M3 4.5Q1 5 1 7.5Q1 10 3 10Q5.3 10 5.2 7.2Q5 4.3 2.6 4.7",
            6.4,
        ),
        'p' => ("M1 5L1 13.5M1 6Q5 3 5.2 7Q5 10.5 1 9.3", 6.4),
        'q' => ("M5 5Q1 4 1 7.2Q1.2 9.8 3 9.5Q5 9 5 5L5 13.5L6.5 12", 6.8),
        'r' => ("M1 5L1 10M1 7Q2.5 4.5 4.3 5", 5.0),
        's' => (
            "M4.6 5Q1.5 4 1.4 5.8Q1.6 7 3.4 7.3Q5 8 4.2 9.4Q3 10.5.8 9.4",
            5.7,
        ),
        't' => ("M2 1.5L2 8.5Q2.2 10.3 4.2 9.6M.4 4.6L4 4.3", 4.9),
        'u' => ("M1 5Q.8 10 3 10Q5 9.5 5 5L5.3 10", 6.5),
        'v' => ("M.8 5L3 10L5.2 4.8", 6.0),
        'w' => ("M.8 5L2.4 10L4 6L5.6 10L7.4 4.8", 8.2),
        'x' => ("M1 5L5 10M5 4.8L.8 10", 6.0),
        'y' => ("M1 5Q1 9 3 9Q5 8.5 5 5L4.6 11Q4 14 1 12.8", 6.4),
        'z' => ("M1 5L5 4.8L1 10L5.2 9.8", 6.2),
        'A' => ("M.8 10L3.6 0L6.4 10M1.9 6.4L5.4 6.2", 7.4),
        'B' => (
            "M1 0L1 10M1 .2Q5 0 4.8 2.4Q4.6 4.6 1 4.8Q5.8 4.6 5.6 7.4Q5.2 10 1 9.9",
            6.9,
        ),
        'C' => ("M6 1.6Q3.4-1 1.6 2Q.4 5 1.6 8.2Q3.6 11.2 6.2 8.4", 7.2),
        'D' => ("M1 0L1 10M1 .1Q6.4.4 6.3 5Q6 9.8 1 9.9", 7.6),
        'E' => ("M5.6.1L1 .3L1 9.9L5.8 9.7M1 4.9L4.8 4.8", 6.7),
        'F' => ("M5.6.1L1 .3L1 10M1 4.9L4.6 4.8", 6.4),
        'G' => (
            "M6 1.6Q3.4-1 1.6 2Q.4 5 1.6 8.2Q3.8 11 6.2 8.6L6.2 5.6L3.9 5.7",
            7.4,
        ),
        'H' => ("M1 0L1 10M6.2 0L6.2 10M1 4.9L6.2 4.8", 7.4),
        'I' => ("M1.2 0L1.3 10", 3.0),
        'J' => ("M4.6 0L4.6 7.6Q4.2 10.4 1 9", 6.0),
        'K' => ("M1 0L1 10M5.8 0L1 5.6M2.6 4.2L6 10", 6.9),
        'L' => ("M1 0L1 9.9L5.4 9.7", 6.2),
        'M' => ("M.9 10L1.2 0L4 6.4L6.9 0L7.2 10", 8.4),
        'N' => ("M1 10L1 0L6 10L6.1 0", 7.4),
        'O' => (
            "M3.8 0Q.8.6.8 5Q1 10 3.8 10Q6.9 9.8 6.8 4.9Q6.6.2 3.4.1",
            8.0,
        ),
        'P' => ("M1 10L1 0Q5.8-.4 5.7 2.8Q5.4 5.6 1 5.4", 6.8),
        'Q' => (
            "M3.8 0Q.8.6.8 5Q1 10 3.8 10Q6.9 9.8 6.8 4.9Q6.6.2 3.4.1M4.6 7.6L7 10.8",
            8.0,
        ),
        'R' => ("M1 10L1 0Q5.6-.4 5.5 2.6Q5.2 5.2 1 5.2M3 5.2L6 10", 7.0),
        'S' => (
            "M5.4 1.4Q3-.9 1.4 1.4Q.8 3.8 3.4 4.8Q6.2 6 5.4 8.4Q3.6 11 .8 8.6",
            6.7,
        ),
        'T' => ("M.4.3L6.4.1M3.4.2L3.5 10", 7.0),
        'U' => ("M1 0L1 7Q1.2 10 3.6 10Q6.2 9.8 6.1 7L6.1 0", 7.4),
        'V' => ("M.6 0L3.4 10L6.2 0", 7.0),
        'W' => ("M.6 0L2.4 10L4.4 3L6.4 10L8.2 0", 9.0),
        'X' => ("M.8 0L6 10M5.8 0L.7 10", 6.9),
        'Y' => ("M.6 0L3.3 5L6 0M3.3 5L3.2 10", 6.8),
        'Z' => ("M.8.2L5.8.1L.8 9.9L6 9.7", 6.9),
        '0' => (
            "M3.2 0Q.8 1 .8 5Q.8 10 3 10Q5.6 9.8 5.5 4.6Q5.2 0 2.8.2",
            6.8,
        ),
        '1' => ("M1 2L3 0L3 10", 4.6),
        '2' => (
            "M1 2.2Q1.6 0 3.4 0Q6 .6 4.8 3.8Q3.5 7 .8 10Q3 9.4 6 9.8",
            7.0,
        ),
        '3' => (
            "M1 1Q5 -1 5 2Q4.8 4.4 2.4 4.6Q5.8 4.8 5.4 7.6Q4.6 10.8.8 9.4",
            6.6,
        ),
        '4' => ("M3.6 0L.8 6.6L6 6.2M4.6 3.8L4.4 10", 7.0),
        '5' => ("M5.4.2L1.6.4L1.2 4.4Q5.6 3.4 5.4 6.8Q5 10.6.8 9.6", 6.6),
        '6' => (
            "M4.8.2Q1 2.4 1 7Q1.2 10 3.2 10Q5.6 9.6 5.2 7Q4.2 4.8 1.2 6.8",
            6.6,
        ),
        '7' => ("M.8.4L5.6.2Q3.4 4.6 2.6 10M1.8 5.2L5 5", 6.4),
        '8' => (
            "M4.8 1.4Q3-.8 1.4 1.4Q1 3.4 3.4 4.8Q6 7 4.6 9.2Q2.6 11 1 8.8Q.6 6.6 3 4.8Q5.4 3 4.8 1.4",
            6.6,
        ),
        '9' => ("M5 2Q3-.8 1.2 1.8Q.6 5 3 5.2Q5 5 5 2L4.6 10", 6.4),
        '.' => ("M1 9.8L1.2 10", 3.0),
        ',' => ("M1.4 9.4L.8 11.6", 3.0),
        ':' => ("M1 5.6L1.1 5.9M1 9.6L1.1 9.9", 3.0),
        ';' => ("M1.3 5.6L1.4 5.9M1.5 9.4L.8 11.6", 3.2),
        '-' => ("M.8 7L4 6.8", 5.4),
        '_' => ("M.3 11.6L5.4 11.5", 6.0),
        '+' => ("M.8 6L5.2 5.8M3 3.6L3 8.2", 6.4),
        '=' => ("M.8 5L5 4.9M.8 7.8L5 7.7", 6.2),
        '/' => ("M.6 11L4.4 0", 5.4),
        '(' => ("M3 -.6Q.2 5 3 11.4", 4.0),
        ')' => ("M.8 -.6Q3.6 5 .8 11.4", 4.2),
        '!' => ("M1.2 0L1.2 7M1.2 9.6L1.3 10", 3.0),
        '?' => ("M1 1.8Q2.4-.8 4.4.8Q5.6 3 3 4.8L2.8 7M2.7 9.6L2.8 10", 6.2),
        '\'' => ("M1 0L.9 2.4", 2.4),
        '"' => ("M1 0L.9 2.4M3 0L2.9 2.4", 4.4),
        '*' => ("M3 2L3 6.6M1 3L5 5.8M5 2.8L1 5.8", 6.0),
        '%' => (
            "M5.6.2L.9 10M1.6.8Q.4 2 1.6 3Q3 2.2 1.6.8M5 7Q3.8 8.2 5 9.4Q6.4 8.4 5 7",
            7.0,
        ),
        _ => return None,
    })
}
