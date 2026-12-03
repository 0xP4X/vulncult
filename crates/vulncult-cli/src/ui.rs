//! Terminal presentation: colour (off for pipes, NO_COLOR or --no-color),
//! rounded panels, a big grade tile, gauges, sparklines, severity chips,
//! aligned tables and a spinner. Everything measures *visible* width, so
//! colour codes never break the layout.

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

static COLOR: AtomicBool = AtomicBool::new(true);

pub fn init(no_color: bool) {
    let enabled = !no_color && std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal();
    COLOR.store(enabled, Ordering::Relaxed);
}

pub fn color_on() -> bool {
    COLOR.load(Ordering::Relaxed)
}

fn paint(code: &str, text: &str) -> String {
    if color_on() && !text.is_empty() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

pub fn bold(t: &str) -> String {
    paint("1", t)
}
pub fn dim(t: &str) -> String {
    paint("2", t)
}
pub fn red(t: &str) -> String {
    paint("38;5;203", t)
}
pub fn green(t: &str) -> String {
    paint("38;5;78", t)
}
pub fn yellow(t: &str) -> String {
    paint("38;5;221", t)
}
pub fn cyan(t: &str) -> String {
    paint("38;5;81", t)
}
pub fn violet(t: &str) -> String {
    paint("38;5;141", t)
}
pub fn accent(t: &str) -> String {
    paint("1;38;5;141", t)
}

// ---- measuring ---------------------------------------------------------------

/// Visible width: ANSI escapes removed. Box, block and arrow glyphs are one column.
pub fn width_of(text: &str) -> usize {
    let mut n = 0;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for d in chars.by_ref() {
                if d.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            n += 1;
        }
    }
    n
}

pub fn pad(text: &str, width: usize) -> String {
    let w = width_of(text);
    if w >= width {
        text.to_string()
    } else {
        format!("{text}{}", " ".repeat(width - w))
    }
}

pub fn pad_left(text: &str, width: usize) -> String {
    let w = width_of(text);
    if w >= width {
        text.to_string()
    } else {
        format!("{}{text}", " ".repeat(width - w))
    }
}

/// Cut plain text to `width` columns with an ellipsis.
pub fn clip(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_string();
    }
    let mut out: String = text.chars().take(width.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Word-wrap plain text to `width` columns.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > width {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

/// Usable width: the terminal, clamped to 60..=100 so panels stay readable.
pub fn term_width() -> usize {
    let cols = std::env::var("COLUMNS")
        .ok()
        .and_then(|c| c.parse::<usize>().ok())
        .or_else(|| terminal_size::terminal_size().map(|(w, _)| w.0 as usize))
        .unwrap_or(88);
    cols.clamp(60, 100)
}

// ---- building blocks ---------------------------------------------------------

/// A rounded panel. `title` sits in the top border; lines are padded inside.
pub fn panel(title: &str, lines: &[String]) -> String {
    let outer = term_width();
    let inner = outer - 4;
    let mut out = String::new();
    let head = if title.is_empty() { String::new() } else { format!(" {} ", accent(title)) };
    let fill = outer.saturating_sub(3 + width_of(&head));
    out.push_str(&dim("╭─"));
    out.push_str(&head);
    out.push_str(&dim(&format!("{}╮", "─".repeat(fill))));
    out.push('\n');
    for line in lines {
        out.push_str(&dim("│ "));
        out.push_str(&pad(line, inner));
        out.push_str(&dim(" │"));
        out.push('\n');
    }
    out.push_str(&dim(&format!("╰{}╯", "─".repeat(outer - 2))));
    out
}

/// A thin rule with a label, for sections inside a panel.
pub fn rule(label: &str) -> String {
    let inner = term_width() - 4;
    let head = format!("{} ", bold(label));
    format!("{head}{}", dim(&"─".repeat(inner.saturating_sub(width_of(&head)))))
}

pub fn grade_rank(grade: &str) -> i32 {
    match grade {
        "A" => 5,
        "B" => 4,
        "C" => 3,
        "D" => 2,
        "F" => 1,
        _ => 0,
    }
}

fn grade_colors(grade: Option<&str>) -> (&'static str, &'static str) {
    // (background tile, foreground text)
    match grade {
        Some("A") => ("48;5;35", "38;5;35"),
        Some("B") => ("48;5;71", "38;5;71"),
        Some("C") => ("48;5;178", "38;5;178"),
        Some("D") => ("48;5;166", "38;5;166"),
        Some("F") => ("48;5;160", "38;5;160"),
        _ => ("48;5;240", "38;5;245"),
    }
}

/// Three-row grade tile, 9 columns wide.
pub fn grade_tile(grade: Option<&str>) -> [String; 3] {
    let (bg, _) = grade_colors(grade);
    let letter = grade.unwrap_or("?");
    if !color_on() {
        return ["┌───────┐".into(), format!("│   {letter}   │"), "└───────┘".into()];
    }
    let blank = format!("\x1b[{bg}m         \x1b[0m");
    let mid = format!("\x1b[{bg};1;97m    {letter}    \x1b[0m");
    [blank.clone(), mid, blank]
}

/// One-line badge, e.g. ` A ` on a coloured background.
pub fn grade_badge(grade: Option<&str>) -> String {
    let (bg, _) = grade_colors(grade);
    let letter = grade.unwrap_or("?");
    if color_on() {
        format!("\x1b[{bg};1;97m {letter} \x1b[0m")
    } else {
        format!("[{letter}]")
    }
}

pub fn grade_text(grade: Option<&str>) -> String {
    let (_, fg) = grade_colors(grade);
    paint(&format!("1;{fg}"), grade.unwrap_or("–"))
}

/// ▲ improved, ▼ worse, ▬ same, ● first scan.
pub fn trend(current: Option<&str>, previous: Option<&str>) -> String {
    match (current, previous) {
        (_, None) => dim("●"),
        (Some(c), Some(p)) if grade_rank(c) > grade_rank(p) => green("▲"),
        (Some(c), Some(p)) if grade_rank(c) < grade_rank(p) => red("▼"),
        _ => dim("▬"),
    }
}

/// `● HIGH` chip, fixed width.
pub fn severity(sev: &str) -> String {
    let label = format!("● {:<8}", sev.to_uppercase());
    match sev {
        "critical" => paint("1;38;5;197", &label),
        "high" => red(&label),
        "medium" => yellow(&label),
        "low" => cyan(&label),
        _ => dim(&label),
    }
}

/// Gauge: `━━━━━━━━━━━──────── 72`. Coloured by score band.
pub fn gauge(score: i64, width: usize) -> String {
    let filled = ((score.clamp(0, 100) as usize) * width + 50) / 100;
    let on = "━".repeat(filled);
    let off = "─".repeat(width - filled);
    let on = if score >= 80 { green(&on) } else if score >= 60 { yellow(&on) } else { red(&on) };
    format!("{on}{} {}", dim(&off), bold(&score.to_string()))
}

/// Block bar used by older call sites and tests: `█████░░░░░ 50`.
pub fn bar(score: i64, width: usize) -> String {
    let filled = ((score.clamp(0, 100) as usize) * width + 50) / 100;
    let body = format!("{}{}", "█".repeat(filled), "░".repeat(width - filled));
    let colored = if score >= 80 { green(&body) } else if score >= 60 { yellow(&body) } else { red(&body) };
    format!("{colored} {score}")
}

/// Sparkline of scores (oldest first): `▂▃▅▇█`. Ungraded scans show as `·`.
pub fn sparkline(scores: &[Option<i64>]) -> String {
    const TICKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let mut out = String::new();
    for s in scores {
        match s {
            Some(v) => {
                let idx = ((v.clamp(&0, &100) * 7 + 50) / 100) as usize;
                let tick = TICKS[idx].to_string();
                out.push_str(&if *v >= 80 { green(&tick) } else if *v >= 60 { yellow(&tick) } else { red(&tick) });
            }
            None => out.push_str(&dim("·")),
        }
    }
    out
}

/// Stacked proportion bar from (count, colour fn) segments. Segments painted
/// with `dim` are drawn as light shade so "remaining" reads as empty.
pub fn stacked(segments: &[(i64, fn(&str) -> String)], width: usize) -> String {
    let total: i64 = segments.iter().map(|(n, _)| *n).sum::<i64>().max(1);
    let mut out = String::new();
    let mut used = 0;
    for (i, (n, paint_fn)) in segments.iter().enumerate() {
        let mut cells = ((*n as usize) * width + (total as usize) / 2) / total as usize;
        if *n > 0 && cells == 0 {
            cells = 1;
        }
        if i == segments.len() - 1 {
            cells = width.saturating_sub(used);
        }
        cells = cells.min(width.saturating_sub(used));
        used += cells;
        let glyph = if *paint_fn as usize == dim as fn(&str) -> String as usize { "░" } else { "█" };
        out.push_str(&paint_fn(&glyph.repeat(cells)));
    }
    out
}

/// Small key/value line: `label  value` with a dim label of fixed width.
pub fn kv(label: &str, value: &str, label_width: usize) -> String {
    format!("{} {}", dim(&pad(label, label_width)), value)
}

pub fn ok_mark(ok: bool) -> String {
    if ok {
        green("✔")
    } else {
        red("✘")
    }
}

pub fn brand() -> String {
    format!("{} {}", violet("◆"), accent("VulnCult"))
}

/// Short relative time from an ISO timestamp, e.g. "3d ago".
pub fn ago(iso: &str) -> String {
    let Some(days) = days_since(iso) else { return iso.chars().take(10).collect() };
    match days {
        0 => "today".into(),
        1 => "yesterday".into(),
        d if d < 60 => format!("{d}d ago"),
        d => format!("{}mo ago", d / 30),
    }
}

fn days_since(iso: &str) -> Option<i64> {
    let date = iso.get(0..10)?;
    let mut parts = date.split('-').map(|p| p.parse::<i64>().ok());
    let (y, m, d) = (parts.next()??, parts.next()??, parts.next()??);
    let then = days_from_civil(y, m, d);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs() as i64 / 86_400;
    Some((now - then).max(0))
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub struct Spinner {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Spinner {
    /// Animated on a terminal, with rotating stage hints; a single line otherwise.
    pub fn start(message: &str) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        if !std::io::stderr().is_terminal() {
            eprintln!("{message}");
            return Self { stop, handle: None };
        }
        let flag = stop.clone();
        let msg = message.to_string();
        let handle = std::thread::spawn(move || {
            let frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
            let stages = ["resolving and scoping", "TLS and transport", "headers and cookies", "exposure checks", "grading evidence", "signing the record"];
            let started = Instant::now();
            let mut i = 0;
            while !flag.load(Ordering::Relaxed) {
                let secs = started.elapsed().as_secs();
                let stage = stages[((secs / 4) as usize).min(stages.len() - 1)];
                eprint!("\r\x1b[2K  {} {}  {}  {}", violet(frames[i % frames.len()]), msg, dim(stage), dim(&format!("{secs}s")));
                let _ = std::io::stderr().flush();
                i += 1;
                std::thread::sleep(Duration::from_millis(80));
            }
            eprint!("\r\x1b[2K");
            let _ = std::io::stderr().flush();
        });
        Self { stop, handle: Some(handle) }
    }

    pub fn finish(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_days() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2026, 12, 3), 20_790);
    }

    #[test]
    fn bar_is_proportional() {
        init(true);
        assert_eq!(bar(50, 10), "█████░░░░░ 50");
        assert_eq!(bar(100, 4), "████ 100");
    }

    #[test]
    fn trend_arrows() {
        init(true);
        assert_eq!(trend(Some("A"), Some("C")), "▲");
        assert_eq!(trend(Some("D"), Some("B")), "▼");
        assert_eq!(trend(Some("B"), None), "●");
    }

    #[test]
    fn widths_ignore_colour() {
        assert_eq!(width_of("\x1b[1;32mA\x1b[0m ━━"), 4);
        assert_eq!(pad("ab", 4), "ab  ");
        assert_eq!(clip("abcdef", 4), "abc…");
        assert_eq!(wrap("one two three", 7), vec!["one two", "three"]);
    }

    #[test]
    fn panel_lines_have_equal_width() {
        init(true);
        std::env::set_var("COLUMNS", "70");
        let p = panel("Title", &["x".into(), "a longer line".into()]);
        let widths: Vec<usize> = p.lines().map(width_of).collect();
        assert!(widths.iter().all(|w| *w == 70), "{widths:?}");
    }

    #[test]
    fn sparkline_and_stack() {
        init(true);
        assert_eq!(sparkline(&[Some(0), Some(100), None]), "▁█·");
        assert_eq!(width_of(&stacked(&[(1, green), (3, red)], 8)), 8);
    }
}
