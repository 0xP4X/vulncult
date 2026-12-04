//! Commands that talk to a VulnCult account: login, scans, grades, history,
//! signed proofs, compliance, advisories, MCP setup and diagnostics.

use crate::client::{self, Api, ApiError};
use crate::receipt;
use crate::ui::{self, accent, bold, clip, cyan, dim, green, kv, pad, panel, red, rule, violet, wrap, yellow};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{IsTerminal, Read};

pub const PROFILES: &[&str] = &[
    "full", "free", "web", "transport", "exposure", "email", "edge", "infrastructure", "php", "network", "ai_code", "active",
    "comprehensive",
];

fn s<'a>(v: &'a Value, path: &[&str]) -> &'a str {
    let mut cur = v;
    for key in path {
        cur = match cur.get(key) {
            Some(next) => next,
            None => return "",
        };
    }
    cur.as_str().unwrap_or("")
}

fn opt<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str).filter(|x| !x.is_empty())
}

fn n(v: &Value) -> i64 {
    v.as_i64().unwrap_or(0)
}

pub fn host_of(target: &str) -> String {
    let rest = target.split("://").nth(1).unwrap_or(target);
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or(host);
    let host = if host.starts_with('[') {
        host.split(']').next().map(|h| format!("{h}]")).unwrap_or_default()
    } else {
        host.split(':').next().unwrap_or("").to_string()
    };
    host.to_lowercase()
}

fn print_json(v: &Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

fn hint(text: &str) {
    if std::io::stderr().is_terminal() {
        eprintln!("  {} {}", violet("›"), dim(text));
    }
}

fn inner() -> usize {
    ui::term_width() - 4
}

// ---- account ---------------------------------------------------------------

pub fn login(api_endpoint: &str, key_stdin: bool) -> Result<()> {
    let key = if key_stdin || !std::io::stdin().is_terminal() {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        buf.trim().to_string()
    } else {
        eprintln!("\n  {}  sign in", ui::brand());
        eprintln!("  {}", dim(&format!("Create a key at {}/account/api with the assess and reports scopes.", api_endpoint.trim_end_matches('/'))));
        rpassword::prompt_password("  API key (hidden): ")?.trim().to_string()
    };
    if key.is_empty() {
        bail!("No key entered.");
    }
    // Validate with a read-only call; never start a scan just to test a key.
    let api = Api::new(api_endpoint, Some(key.clone()))?;
    let usage = api.get("/api/v1/usage").context("the key was not accepted")?;
    let place = client::save_key(&key)?;
    println!(
        "{}",
        panel(
            "Signed in",
            &[
                format!("{} {}", green("✔"), bold(s(&usage, &["key", "name"]))),
                kv("key", &dim(&client::mask(&key)), 8),
                kv("stored", &place, 8),
                kv("api", api_endpoint, 8),
            ]
        )
    );
    hint("next: `vulncult status`, or `vulncult scan https://your-site --auth-ref <ref>`");
    Ok(())
}

pub fn logout() -> Result<()> {
    client::delete_key();
    println!("  {} Signed out. The key was removed from this machine; it stays active in your account until you revoke it.", green("✔"));
    Ok(())
}

pub fn whoami(api: &Api, json_out: bool) -> Result<()> {
    let usage = api.get("/api/v1/usage")?;
    if json_out {
        return print_json(&usage);
    }
    let key = &usage["key"];
    let limits = &usage["limits"];
    let used = n(&limits["used_this_month"]);
    let limit = n(&limits["monthly_requests"]).max(1);
    let left = limits["remaining_this_month"].as_i64().unwrap_or(limit - used);
    let scopes: Vec<String> = key["scopes"].as_array().into_iter().flatten().filter_map(Value::as_str).map(|x| cyan(x)).collect();
    let meter = ui::stacked(&[(used, ui::violet), (left, ui::dim)], 30);
    let mut lines = vec![
        kv("key", &bold(s(key, &["name"])), 8),
        kv("scopes", &scopes.join(&dim(" · ")), 8),
        kv("usage", &format!("{meter}  {} used · {} left of {}", bold(&used.to_string()), left, limit), 8),
    ];
    if let Some((source, k)) = client::key_source() {
        lines.push(kv("from", &format!("{source} {}", dim(&client::mask(&k))), 8));
    }
    lines.push(kv("api", &api.endpoint, 8));
    println!("{}", panel("Account", &lines));
    Ok(())
}

// ---- scanning ----------------------------------------------------------------

pub struct ScanOptions {
    pub profile: String,
    pub authorization_reference: Option<String>,
    pub authorization_contact: Option<String>,
    pub fail_on: Option<String>,
    pub json: bool,
    pub auth: Value,
}

fn is_loopback(target: &str) -> bool {
    let host = host_of(target);
    host == "localhost" || host.ends_with(".localhost") || host.starts_with("127.") || host == "[::1]"
}

pub fn scan_url(api: &Api, target: &str, opts: ScanOptions) -> Result<i32> {
    let target = target.trim();
    if !target.starts_with("http://") && !target.starts_with("https://") {
        bail!("The target must start with http:// or https://");
    }
    if !PROFILES.contains(&opts.profile.as_str()) {
        bail!("Unknown profile `{}`. Choose one of: {}", opts.profile, PROFILES.join(", "));
    }
    if !is_loopback(target) && opts.authorization_reference.as_deref().map(str::trim).unwrap_or("").len() < 3 {
        bail!(
            "Only scan sites you own or have written permission to test.\n\
             Pass --auth-ref with your authorization reference (e.g. a ticket or contract number)."
        );
    }
    let host = host_of(target);
    let history = runs_for(api, &host, 50).unwrap_or_default();

    let mut payload = json!({
        "target": target,
        "authorized": true,
        "profile": opts.profile,
        "authorization_reference": opts.authorization_reference.clone().unwrap_or_else(|| "loopback".into()),
        "authorization_contact": opts.authorization_contact.clone().unwrap_or_default(),
    });
    if let Value::Object(extra) = &opts.auth {
        for (k, v) in extra {
            payload[k] = v.clone();
        }
    }
    let spinner = ui::Spinner::start(&format!("Assessing {} {}", bold(&host), dim(&format!("· {} profile", opts.profile))));
    let result = api.post("/api/v1/verify", &payload);
    spinner.finish();
    let mut report = result?;
    // The saved report carries the evidence-based grade and the ledger entry.
    if report["summary"]["posture"]["grade"].is_null() {
        if let Some(id) = opt(&report, "id").map(str::to_string) {
            if let Ok(saved) = api.get(&format!("/api/v1/runs/{id}")) {
                report = saved;
            }
        }
    }

    if opts.json {
        print_json(&report)?;
    } else {
        let mut extra = Vec::new();
        if let Some(prev) = history.first() {
            extra.extend(delta_lines(api, prev, &report));
        }
        extra.extend(streak_line(&report, &history));
        let mut scores: Vec<Option<i64>> = history.iter().rev().map(|r| r["score"].as_i64()).collect();
        scores.push(report["summary"]["posture"]["score"].as_i64());
        print_report(api, &report, 6, &extra, &scores);
    }
    Ok(fail_code(&report, opts.fail_on.as_deref()))
}

/// Exit code for CI: 1 when the grade or a proven finding crosses `--fail-on`.
pub fn fail_code(report: &Value, fail_on: Option<&str>) -> i32 {
    let Some(rule) = fail_on.map(str::to_lowercase) else { return 0 };
    let posture = &report["summary"]["posture"];
    let grade = posture["grade"].as_str();
    match rule.as_str() {
        g @ ("a" | "b" | "c" | "d" | "f") => {
            let floor = ui::grade_rank(&g.to_uppercase());
            match grade {
                Some(gr) if ui::grade_rank(gr) >= floor && ui::grade_rank(gr) > 0 => 0,
                // An ungraded (incomplete) scan fails a grade gate: it proves nothing.
                _ => 1,
            }
        }
        sev @ ("critical" | "high" | "medium" | "low") => {
            let order = ["critical", "high", "medium", "low"];
            let limit = order.iter().position(|x| *x == sev).unwrap();
            let hit = report["checks"].as_array().into_iter().flatten().any(|c| {
                matches!(c["status"].as_str(), Some("fail" | "confirmed"))
                    && order.iter().position(|x| Some(*x) == c["severity"].as_str()).map(|p| p <= limit).unwrap_or(false)
            });
            i32::from(hit)
        }
        _ => 0,
    }
}

fn print_report(api: &Api, report: &Value, top: usize, extra: &[String], history: &[Option<i64>]) {
    let width = inner();
    let posture = &report["summary"]["posture"];
    let grade = posture["grade"].as_str();
    let target = s(report, &["target"]);
    let tile = ui::grade_tile(grade);
    let side = width.saturating_sub(12);

    let score_line = match posture["score"].as_i64() {
        Some(score) => format!("{}  {}", ui::gauge(score, side.saturating_sub(16).min(36)), bold(s(posture, &["label"]))),
        None => yellow(&clip(&format!("No grade: {}", s(posture, &["incomplete_reason"])), side)),
    };
    let headline = opt(posture, "headline").unwrap_or_else(|| s(report, &["summary", "headline"]));
    let mut lines = vec![
        String::new(),
        format!("{}   {}  {}", tile[0], bold(&host_of(target)), dim(&format!("{} profile · {}", s(report, &["profile"]), ui::ago(s(report, &["created_at"]))))),
        format!("{}   {}", tile[1], score_line),
        format!("{}   {}", tile[2], clip(headline, side)),
        String::new(),
    ];

    let ex = &posture["exposures"];
    if ex.is_object() {
        let by = &ex["by_severity"];
        let chips: Vec<String> = ["critical", "high", "medium", "low"]
            .iter()
            .filter(|sev| n(&by[**sev]) > 0)
            .map(|sev| format!("{} {}", ui::severity(sev).trim_end(), n(&by[*sev])))
            .collect();
        let exposures = if chips.is_empty() {
            green("none found")
        } else {
            format!("{} proven · {}", bold(&n(&ex["proven"]).to_string()), chips.join("  "))
        };
        lines.push(kv("exposures", &exposures, 10));
    }
    if let Some(areas) = posture["hardening"]["areas"].as_array() {
        let labels: Vec<&str> = areas.iter().filter_map(|a| a["label"].as_str()).collect();
        if !labels.is_empty() {
            lines.push(kv("hardening", &clip(&labels.join(" · "), width - 11), 10));
        }
    }
    let checks = report["checks"].as_array().map(|c| c.len()).unwrap_or(0);
    let passed = report["checks"].as_array().into_iter().flatten().filter(|c| c["status"] == "pass").count();
    lines.push(kv("checks", &format!("{} run · {} passed", checks, green(&passed.to_string())), 10));
    if history.len() > 1 {
        let shown: Vec<Option<i64>> = history.iter().rev().take(24).rev().cloned().collect();
        lines.push(kv("history", &format!("{}  {}", ui::sparkline(&shown), dim(&format!("last {} scans", shown.len()))), 10));
    }

    let actions = report["orchestration"]["next_actions"].as_array().cloned().unwrap_or_default();
    if !actions.is_empty() {
        lines.push(String::new());
        lines.push(rule("Fix next"));
        for a in actions.iter().take(top) {
            lines.push(format!("{}  {} {}", violet(s(a, &["priority"])), ui::severity(s(a, &["severity"])), bold(&clip(s(a, &["title"]), width - 18))));
            if let Some(fix) = opt(a, "remediation") {
                for l in wrap(fix, width - 15).into_iter().take(2) {
                    lines.push(format!("{}{}", " ".repeat(15), dim(&l)));
                }
            }
        }
        if actions.len() > top {
            lines.push(format!("{}{}", " ".repeat(15), dim(&format!("+ {} more in the full report", actions.len() - top))));
        }
    }
    let vulns = vuln_lines(report);
    if !vulns.is_empty() {
        lines.push(String::new());
        lines.extend(vulns);
    }
    if !extra.is_empty() {
        lines.push(String::new());
        lines.extend(extra.iter().cloned());
    }
    let id = s(report, &["id"]);
    if !id.is_empty() {
        lines.push(String::new());
        lines.push(kv("report", &cyan(&api.url(&format!("/runs/{id}"))), 10));
        if let Some(seq) = report["ledger"]["seq"].as_i64() {
            lines.push(kv("ledger", &format!("{} entry #{seq} · signed", green("✔")), 10));
        }
    }
    lines.push(String::new());
    println!("{}", panel(&format!("◆ VulnCult · {}", host_of(target)), &lines));
    if !id.is_empty() {
        hint(&format!("`vulncult proof {id} --share` to hand auditors tamper-evident proof"));
    }
}

fn delta_lines(api: &Api, previous: &Value, report: &Value) -> Vec<String> {
    let prev_grade = previous["grade"].as_str();
    let grade = report["summary"]["posture"]["grade"].as_str();
    let (Some(prev_id), Some(cur_id)) = (opt(previous, "id"), opt(report, "id")) else { return vec![] };
    let mut line = format!(
        "{} → {}  {}",
        ui::grade_text(prev_grade),
        ui::grade_text(grade),
        ui::trend(grade, Some(prev_grade.unwrap_or("?")))
    );
    if let Ok(diff) = api.get(&format!("/api/v1/runs/{cur_id}/compare/{prev_id}")) {
        let p = &diff["posture"];
        let fixed = n(&p["resolved"]);
        let new = n(&p["new_or_regressed"]);
        if fixed > 0 {
            line.push_str(&format!("   {}", green(&format!("✔ {fixed} fixed"))));
        }
        if new > 0 {
            line.push_str(&format!("   {}", red(&format!("✘ {new} new"))));
        }
        if fixed == 0 && new == 0 {
            line.push_str(&format!("   {}", dim("no change in findings")));
        }
    }
    line.push_str(&dim(&format!("   vs {}", ui::ago(s(previous, &["created_at"])))));
    vec![kv("since last", &line, 10)]
}

fn streak_line(report: &Value, history: &[Value]) -> Vec<String> {
    if !matches!(report["summary"]["posture"]["grade"].as_str(), Some("A" | "B")) {
        return vec![];
    }
    let streak = 1 + history.iter().take_while(|r| matches!(r["grade"].as_str(), Some("A" | "B"))).count();
    if streak < 2 {
        return vec![];
    }
    vec![kv("streak", &format!("{} {} scans in a row at A or B", yellow("★"), bold(&streak.to_string())), 10)]
}

// ---- history -------------------------------------------------------------------

fn all_runs(api: &Api, limit: usize) -> Result<Vec<Value>> {
    let mut out = Vec::new();
    let mut before = String::new();
    while out.len() < limit {
        let page = (limit - out.len()).min(100);
        let mut path = format!("/api/v1/runs?limit={page}");
        if !before.is_empty() {
            path.push_str(&format!("&before={}", urlencode(&before)));
        }
        let data = api.get(&path)?;
        out.extend(data["runs"].as_array().cloned().unwrap_or_default());
        match data["next_before"].as_str() {
            Some(next) => before = next.to_string(),
            None => break,
        }
    }
    Ok(out)
}

fn urlencode(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn runs_for(api: &Api, host: &str, limit: usize) -> Result<Vec<Value>> {
    Ok(all_runs(api, 300)?.into_iter().filter(|r| host_of(s(r, &["target"])) == host).take(limit).collect())
}

fn latest_run_for(api: &Api, host: &str) -> Result<Option<Value>> {
    Ok(runs_for(api, host, 1)?.into_iter().next())
}

/// `latest`, `latest:<host>`, a host, or a run id.
pub fn resolve_run(api: &Api, reference: &str) -> Result<String> {
    if reference == "latest" {
        return all_runs(api, 1)?.first().and_then(|r| opt(r, "id")).map(str::to_string).context("No saved scans yet.");
    }
    let host_ref = reference
        .strip_prefix("latest:")
        .map(str::to_string)
        .or_else(|| (reference.contains('.') && !reference.contains('/') || reference.contains("://")).then(|| host_of(reference)));
    if let Some(host) = host_ref {
        if let Some(run) = latest_run_for(api, &host)? {
            return Ok(s(&run, &["id"]).to_string());
        }
        if reference.starts_with("latest:") || reference.contains("://") {
            bail!("No saved scans for {host}.");
        }
    }
    Ok(reference.to_string())
}

pub fn status(api: &Api, json_out: bool) -> Result<()> {
    let runs = all_runs(api, 300)?;
    let mut targets: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    for run in &runs {
        targets.entry(host_of(s(run, &["target"]))).or_default().push(run);
    }
    if json_out {
        let rows: Vec<Value> = targets
            .iter()
            .map(|(host, rs)| {
                json!({"host": host, "grade": rs[0]["grade"], "score": rs[0]["score"], "previous_grade": rs.get(1).map(|r| r["grade"].clone()),
                       "scans": rs.len(), "latest_run_id": rs[0]["id"], "scanned_at": rs[0]["created_at"],
                       "history": rs.iter().rev().map(|r| r["score"].clone()).collect::<Vec<_>>()})
            })
            .collect();
        return print_json(&json!({"targets": rows}));
    }
    if targets.is_empty() {
        println!("{}", panel("Portfolio", &[String::new(), "No scans yet.".into(), dim("Start with `vulncult scan https://your-site --auth-ref <ref>`."), String::new()]));
        return Ok(());
    }
    let mut rows: Vec<(&String, &Vec<&Value>)> = targets.iter().collect();
    rows.sort_by_key(|(host, rs)| (-ui::grade_rank(rs[0]["grade"].as_str().unwrap_or("")), (*host).clone()));

    let width = inner();
    let site_w = rows.iter().map(|(h, _)| h.len()).max().unwrap_or(10).clamp(10, width.saturating_sub(62).max(14));
    let mut lines = vec![
        String::new(),
        dim(&format!("{}  grade  {:<20}  {:<12} {:<5} {:<10} {}", pad("site", site_w), "score", "history", "trend", "scanned", "scans")),
    ];
    let mut counts: BTreeMap<&str, i64> = BTreeMap::new();
    for (host, rs) in &rows {
        let latest = rs[0];
        let grade = latest["grade"].as_str();
        *counts.entry(grade.unwrap_or("?")).or_default() += 1;
        let prev = rs.get(1).map(|r| r["grade"].as_str().unwrap_or("?"));
        let score = latest["score"].as_i64().map(|sc| ui::gauge(sc, 15)).unwrap_or_else(|| dim("not gradable"));
        let spark: Vec<Option<i64>> = rs.iter().take(12).rev().map(|r| r["score"].as_i64()).collect();
        lines.push(format!(
            "{}   {}   {}  {}  {}     {}  {}",
            bold(&pad(&clip(host, site_w), site_w)),
            ui::grade_badge(grade),
            pad(&score, 20),
            pad(&ui::sparkline(&spark), 12),
            ui::trend(grade, prev),
            pad(&dim(&ui::ago(s(latest, &["created_at"]))), 10),
            rs.len()
        ));
    }
    lines.push(String::new());
    let total = rows.len() as i64;
    let good = counts.get("A").copied().unwrap_or(0) + counts.get("B").copied().unwrap_or(0);
    let mid = counts.get("C").copied().unwrap_or(0);
    let bad = counts.get("D").copied().unwrap_or(0) + counts.get("F").copied().unwrap_or(0);
    let unknown = counts.get("?").copied().unwrap_or(0);
    lines.push(format!(
        "{}  {} {}  {} {}  {} {}  {} {}",
        ui::stacked(&[(good, ui::green), (mid, ui::yellow), (bad, ui::red), (unknown, ui::dim)], 24),
        green("■"),
        format!("A–B {good}"),
        yellow("■"),
        format!("C {mid}"),
        red("■"),
        format!("D–F {bad}"),
        dim("■"),
        format!("ungraded {unknown}"),
    ));
    lines.push(dim(&format!("{good} of {total} sites at A or B · {} scans on record", runs.len())));
    lines.push(String::new());
    println!("{}", panel("◆ VulnCult · Portfolio", &lines));
    if let Some((host, rs)) = rows.iter().rev().find(|(_, rs)| matches!(rs[0]["grade"].as_str(), Some("C" | "D" | "F"))) {
        hint(&format!("weakest is {host}: `vulncult report {}`", s(rs[0], &["id"])));
    } else {
        hint("everything graded is A or B. Prove it: `vulncult proof latest --share`");
    }
    Ok(())
}

pub fn runs(api: &Api, target: Option<&str>, limit: usize, json_out: bool) -> Result<()> {
    let rows: Vec<Value> = match target {
        Some(t) => runs_for(api, &host_of(t), limit)?,
        None => all_runs(api, limit)?,
    };
    if json_out {
        return print_json(&json!({"runs": rows}));
    }
    let width = inner();
    let site_w = width.saturating_sub(66).clamp(12, 36);
    let mut lines = vec![String::new(), dim(&format!("grade  {:<22}  {}  {:<14} {:<6} {}", "run", pad("site", site_w), "profile", "score", "when"))];
    for r in &rows {
        lines.push(format!(
            " {}   {}  {}  {:<14} {:<6} {}",
            ui::grade_badge(r["grade"].as_str()),
            pad(&dim(s(r, &["id"])), 22),
            bold(&pad(&clip(&host_of(s(r, &["target"])), site_w), site_w)),
            s(r, &["profile"]),
            r["score"].as_i64().map(|x| x.to_string()).unwrap_or_else(|| "–".into()),
            dim(&ui::ago(s(r, &["created_at"])))
        ));
    }
    if rows.is_empty() {
        lines.push("No saved scans.".into());
    }
    lines.push(String::new());
    println!("{}", panel(&format!("Scans{}", target.map(|t| format!(" · {}", host_of(t))).unwrap_or_default()), &lines));
    Ok(())
}

pub fn report(api: &Api, reference: &str, json_out: bool, top: usize) -> Result<()> {
    let id = resolve_run(api, reference)?;
    let report = api.get(&format!("/api/v1/runs/{id}"))?;
    if json_out {
        return print_json(&report);
    }
    let host = host_of(s(&report, &["target"]));
    let history: Vec<Option<i64>> = runs_for(api, &host, 24).unwrap_or_default().iter().rev().map(|r| r["score"].as_i64()).collect();
    print_report(api, &report, top, &[], &history);
    Ok(())
}

pub fn brief(api: &Api, reference: &str, json_out: bool) -> Result<()> {
    let id = resolve_run(api, reference)?;
    let brief = api.get(&format!("/api/v1/runs/{id}/brief"))?;
    if json_out {
        return print_json(&brief);
    }
    let width = inner();
    let mut lines = vec![String::new()];
    if let Some(text) = opt(&brief, "executive_summary") {
        lines.extend(wrap(text, width));
        lines.push(String::new());
    }
    for (i, item) in brief["priority_actions"].as_array().into_iter().flatten().enumerate() {
        lines.push(rule(&format!("{}. {}", i + 1, s(item, &["title"]))));
        lines.push(format!("{}  {}  {}", violet(s(item, &["priority"])), ui::severity(s(item, &["severity"])), dim(s(item, &["module_name"]))));
        for (label, key) in [("why", "why"), ("fix", "remediation"), ("verify", "verification")] {
            if let Some(text) = opt(item, key) {
                for (j, l) in wrap(text, width - 8).into_iter().enumerate() {
                    lines.push(format!("{}{}", if j == 0 { pad(&dim(label), 8) } else { " ".repeat(8) }, l));
                }
            }
        }
        lines.push(String::new());
    }
    println!("{}", panel(&format!("Assessment brief · {}", host_of(s(&brief, &["target"]))), &lines));
    Ok(())
}

pub fn diff(api: &Api, a: &str, b: Option<&str>, json_out: bool) -> Result<()> {
    let (base, current) = match b {
        Some(b) => (resolve_run(api, a)?, resolve_run(api, b)?),
        None => {
            let host = host_of(a);
            let rs = runs_for(api, &host, 2)?;
            if rs.len() < 2 {
                bail!("{host} needs at least two saved scans to compare.");
            }
            (s(&rs[1], &["id"]).to_string(), s(&rs[0], &["id"]).to_string())
        }
    };
    let diff = api.get(&format!("/api/v1/runs/{current}/compare/{base}"))?;
    if json_out {
        return print_json(&diff);
    }
    let width = inner();
    let p = &diff["posture"];
    let mut lines = vec![
        String::new(),
        format!(
            "{}   {}   {}   {}",
            green(&format!("✔ {} resolved", n(&p["resolved"]))),
            red(&format!("✘ {} new or regressed", n(&p["new_or_regressed"]))),
            dim(&format!("▬ {} persisted", n(&p["persisted"]))),
            dim(&format!("net {:+}", n(&p["net_change"])))
        ),
        String::new(),
    ];
    let groups: [(&str, &[&str], fn(&str) -> String, &str); 4] = [
        ("Fixed", &["resolved", "improved"], ui::green, "✔"),
        ("New or worse", &["new", "regressed", "worsened"], ui::red, "✘"),
        ("Could not check", &["verification_gap", "removed"], ui::yellow, "?"),
        ("Unchanged", &["persisted"], ui::dim, "▬"),
    ];
    let changes = diff["changes"].as_array().cloned().unwrap_or_default();
    for (label, kinds, paint, mark) in groups {
        let items: Vec<&Value> = changes.iter().filter(|c| kinds.contains(&s(c, &["type"]))).collect();
        if items.is_empty() {
            continue;
        }
        lines.push(rule(&format!("{label} ({})", items.len())));
        for c in items {
            let title = opt(c, "title").unwrap_or_else(|| s(c, &["check_id"]));
            lines.push(format!("{} {}  {}", paint(mark), clip(title, width - 22), dim(s(c, &["type"]))));
        }
        lines.push(String::new());
    }
    println!("{}", panel(&format!("Change review · {}", host_of(s(&diff, &["target"]))), &lines));
    Ok(())
}

// ---- proof ------------------------------------------------------------------------

fn published_keys(api: &Api) -> Result<Vec<(String, String)>> {
    let data = api.get_public("/api/ledger/keys")?;
    Ok(data["keys"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|k| Some((k["key_id"].as_str()?.to_string(), k["public_key"].as_str()?.to_string())))
        .collect())
}

fn check_lines(checks: &[receipt::Check]) -> Vec<String> {
    let width = inner();
    checks
        .iter()
        .map(|c| format!("{} {}  {}", ui::ok_mark(c.ok), pad(c.name, 15), dim(&clip(&c.detail, width - 19))))
        .collect()
}

pub fn proof(api: &Api, reference: &str, share: bool, save: Option<&str>, json_out: bool) -> Result<i32> {
    let id = resolve_run(api, reference)?;
    let data = if share { api.post(&format!("/api/v1/runs/{id}/share"), &json!({}))? } else { api.get(&format!("/api/v1/runs/{id}/receipt"))? };
    let receipt_value = &data["receipt"];
    if let Some(path) = save {
        std::fs::write(path, serde_json::to_string_pretty(receipt_value)?)?;
    }
    if json_out {
        print_json(&data)?;
        return Ok(0);
    }
    let width = inner();
    let body: Value = serde_json::from_str(s(receipt_value, &["body"])).unwrap_or(Value::Null);
    let statement = &body["statement"];
    let checks = receipt::verify(receipt_value, &published_keys(api)?);
    let ok = receipt::all_ok(&checks);
    let mut lines = vec![
        String::new(),
        kv("site", &bold(s(statement, &["host"])), 10),
        kv("entry", &format!("#{} in the VulnCult ledger", receipt_value["seq"]), 10),
        kv("recorded", s(&data, &["entry", "recorded_at"]), 10),
        kv("report", &dim(&clip(&format!("sha256 {}", s(statement, &["report_sha256"])), width - 11)), 10),
        String::new(),
        rule("Checked on this machine"),
    ];
    lines.extend(check_lines(&checks));
    lines.push(String::new());
    lines.push(if ok {
        format!("{} {}", green("✔"), bold("Signed by VulnCult and unaltered since it was recorded."))
    } else {
        format!("{} {}", red("✘"), bold("This receipt did not verify."))
    });
    if let Some(url) = opt(&data["entry"], "verify_url") {
        lines.push(String::new());
        lines.push(kv("public", &cyan(url), 10));
    }
    if let Some(path) = save {
        lines.push(kv("saved", path, 10));
    }
    lines.push(String::new());
    println!("{}", panel("Signed proof", &lines));
    if opt(&data["entry"], "verify_url").is_none() {
        hint(&format!("`vulncult proof {id} --share` creates a public link for auditors and customers"));
    }
    if let Some(path) = save {
        hint(&format!("anyone can check it offline: `vulncult verify {path}`"));
    }
    Ok(if ok { 0 } else { 1 })
}

/// Verify a receipt file, a /verify/<token> link, or `-` for stdin.
pub fn verify(api: &Api, source: &str, pinned_key: Option<&str>, json_out: bool) -> Result<i32> {
    let receipt_value: Value = if let Some(token) = source.split("/verify/").nth(1).filter(|_| source.starts_with("http")) {
        let token = token.trim_end_matches('/');
        api.get_public(&format!("/api/ledger/receipts/{token}"))?["receipt"].clone()
    } else {
        let text = if source == "-" {
            let mut buf = String::new();
            std::io::stdin().read_to_string(&mut buf)?;
            buf
        } else {
            std::fs::read_to_string(source).with_context(|| format!("could not read {source}"))?
        };
        let v: Value = serde_json::from_str(&text).context("the receipt is not JSON")?;
        if v.get("receipt").is_some() {
            v["receipt"].clone()
        } else {
            v
        }
    };
    let keys = match pinned_key {
        Some(k) => vec![(s(&receipt_value, &["key_id"]).to_string(), k.to_string())],
        None => published_keys(api)?,
    };
    let checks = receipt::verify(&receipt_value, &keys);
    let ok = receipt::all_ok(&checks);
    if json_out {
        let rows: Vec<Value> = checks.iter().map(|c| json!({"name": c.name, "ok": c.ok, "detail": c.detail})).collect();
        print_json(&json!({"valid": ok, "checks": rows}))?;
    } else {
        let body: Value = serde_json::from_str(s(&receipt_value, &["body"])).unwrap_or(Value::Null);
        let mut lines = vec![String::new()];
        if let Some(host) = opt(&body["statement"], "host") {
            lines.push(kv("site", &bold(host), 8));
            lines.push(kv("entry", &format!("#{}", receipt_value["seq"]), 8));
            lines.push(String::new());
        }
        lines.extend(check_lines(&checks));
        lines.push(String::new());
        lines.push(if ok { format!("{} {}", green("✔"), bold("Valid receipt")) } else { format!("{} {}", red("✘"), bold("Invalid receipt: altered or not signed by VulnCult")) });
        lines.push(dim(if pinned_key.is_some() { "Checked against the key you pinned." } else { "Pin the key with --key <base64url> to trust nothing but the maths." }));
        lines.push(String::new());
        println!("{}", panel("Receipt verification", &lines));
    }
    Ok(if ok { 0 } else { 1 })
}

// ---- compliance ------------------------------------------------------------------

pub fn compliance(api: &Api, all: bool, json_out: bool) -> Result<i32> {
    let m = match api.get("/api/v1/compliance") {
        Ok(m) => m,
        Err(e) if e.downcast_ref::<ApiError>().map(|a| a.status == 404).unwrap_or(false) => {
            println!("{}", panel("Regulator Autopilot", &[String::new(), "Compliance frameworks are not available yet.".into(), dim("Your organization's compliance coverage will show here once its framework is supported."), String::new()]));
            return Ok(0);
        }
        Err(e) => return Err(e),
    };
    if json_out {
        print_json(&m)?;
        return Ok(0);
    }
    let width = inner();
    let sm = &m["summary"];
    let c = |k: &str| n(&sm[k]);
    let register_done = ["implemented", "not_applicable", "exempt_proportionality"].iter().map(|k| n(&sm["register"][*k])).sum::<i64>();
    let mut lines = vec![
        String::new(),
        format!("{}  {}  {}", bold(s(&m, &["framework", "name"])), dim(s(&m, &["framework", "version"])), accent(&format!("Tier {}", m["tier"]))),
        String::new(),
        rule("Tested by VulnCult"),
        format!(
            "{}  {} of {} requirements",
            ui::stacked(&[(c("current"), ui::green), (c("due_soon"), ui::yellow), (c("overdue"), ui::red), (c("no_evidence"), |t| ui::red(t)), (0, ui::dim)], 30),
            bold(&c("current").to_string()),
            c("automated_or_partial")
        ),
        format!(
            "{} current   {} due soon   {} overdue   {} no scan yet",
            green(&format!("■ {}", c("current"))),
            yellow(&format!("■ {}", c("due_soon"))),
            red(&format!("■ {}", c("overdue"))),
            red(&format!("□ {}", c("no_evidence")))
        ),
        String::new(),
        rule("Organization's register"),
        format!("{}  {} of {} requirements recorded", ui::stacked(&[(register_done, ui::cyan), (c("total") - register_done, ui::dim)], 30), bold(&register_done.to_string()), c("total")),
        String::new(),
    ];
    let mut rows = m["rows"].as_array().cloned().unwrap_or_default();
    // Requirements missing VulnCult evidence first: they are fixed by scanning, today.
    rows.sort_by_key(|r| match s(r, &["automated_status"]) {
        "overdue" => 0,
        "no_evidence" => 1,
        "due_soon" => 2,
        _ => 3,
    });
    let mut listed = Vec::new();
    for r in &rows {
        let auto = s(r, &["automated_status"]);
        let reg = s(r, &["register_status"]);
        let auto_needs = matches!(auto, "overdue" | "no_evidence" | "due_soon");
        let reg_needs = s(r, &["coverage"]) != "automated" && matches!(reg, "not_started" | "in_progress");
        if auto_needs || (all && reg_needs) {
            let label = match auto {
                "overdue" => red("overdue  "),
                "no_evidence" => red("no scan  "),
                "due_soon" => yellow("due soon "),
                _ => dim(if reg == "in_progress" { "in prog. " } else { "to record" }),
            };
            let due = opt(r, "next_due").map(|d| dim(&format!(" due {d}"))).unwrap_or_default();
            listed.push(format!("{} {}  {}{}", pad(&violet(s(r, &["ref"])), 6), label, clip(s(r, &["title"]), width - 34), due));
        }
    }
    if listed.is_empty() {
        lines.push(format!("{} {}", green("✔"), bold("Everything VulnCult tests is current.")));
    } else {
        lines.push(rule(if all { "Needs action" } else { "Needs a scan" }));
        let total = listed.len();
        lines.extend(listed.into_iter().take(15));
        if total > 15 {
            lines.push(dim(&format!("+ {} more · full list with --json or in the web app", total - 15)));
        }
    }
    lines.push(String::new());
    println!("{}", panel("◆ Regulator Autopilot", &lines));
    if !all {
        hint("`vulncult compliance --all` also lists register requirements still to record");
    }
    Ok(i32::from(c("overdue") + c("no_evidence") > 0))
}

// ---- advisories ------------------------------------------------------------------

pub fn advisories(api: &Api, query: &str, severity: Option<&str>, kev: bool, limit: usize, json_out: bool) -> Result<()> {
    let mut path = format!("/api/advisories?q={}&limit={}", urlencode(query), limit);
    if let Some(sev) = severity {
        path.push_str(&format!("&severity={}", urlencode(sev)));
    }
    let data = api.get_public(&path)?;
    let mut rows = data["results"].as_array().cloned().unwrap_or_default();
    if kev {
        rows.retain(|r| r["known_exploited"].as_bool().unwrap_or(false));
    }
    if json_out {
        return print_json(&json!({"results": rows}));
    }
    let width = inner();
    let mut lines = vec![String::new()];
    for r in &rows {
        let epss = r["epss_score"].as_f64().map(|e| format!("EPSS {:>3.0}%", e * 100.0)).unwrap_or_else(|| "        ".into());
        let kev_tag = if r["known_exploited"].as_bool().unwrap_or(false) { red("KEV") } else { dim("   ") };
        lines.push(format!("{}  {} {}  {}  {}", bold(&pad(s(r, &["cve_id"]), 16)), advisory_severity(r), kev_tag, dim(&epss), clip(s(r, &["title"]), width.saturating_sub(54))));
    }
    if rows.is_empty() {
        lines.push("No advisories match.".into());
    }
    lines.push(String::new());
    let title = if query.is_empty() { "Advisories".to_string() } else { format!("Advisories · {query}") };
    println!("{}", panel(&title, &lines));
    Ok(())
}

/// An advisory no source has scored yet (severity "unknown").
fn unscored(r: &Value) -> bool {
    matches!(s(r, &["severity"]), "" | "unknown")
}

/// Severity column for the advisory list, 16 columns wide either way.
fn advisory_severity(r: &Value) -> String {
    if unscored(r) {
        dim("Not scored yet  ")
    } else {
        format!("{}      ", ui::severity(s(r, &["severity"])))
    }
}

pub fn advisory(api: &Api, cve: &str, json_out: bool) -> Result<()> {
    let r = api.get_public(&format!("/api/advisories/{}", urlencode(cve.trim())))?;
    if json_out {
        return print_json(&r);
    }
    let width = inner();
    let mut lines = vec![
        String::new(),
        match (unscored(&r), r["cvss_score"].as_f64()) {
            (true, _) => dim("Not scored yet"),
            (false, Some(score)) => format!("{}  CVSS {}", ui::severity(s(&r, &["severity"])), bold(&format!("{score:.1}"))),
            (false, None) => ui::severity(s(&r, &["severity"])),
        },
        bold(&clip(s(&r, &["title"]), width)),
        String::new(),
    ];
    lines.extend(wrap(s(&r, &["description"]), width));
    if r["known_exploited"].as_bool().unwrap_or(false) {
        lines.push(String::new());
        lines.push(format!("{} {}", red("▲ Known exploited (CISA KEV)."), s(&r, &["required_action"])));
    }
    if let Some(e) = r["epss_score"].as_f64() {
        lines.push(String::new());
        lines.push(kv("EPSS", &format!("{}  {:.1}% chance of exploitation in the next 30 days", ui::gauge((e * 100.0) as i64, 20), e * 100.0), 6));
    }
    lines.push(String::new());
    println!("{}", panel(s(&r, &["cve_id"]), &lines));
    Ok(())
}

// ---- possible known vulnerabilities -----------------------------------------

/// Numeric-aware version order for picking the highest fixed version.
fn version_key(v: &str) -> Vec<(u64, String)> {
    v.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|p| !p.is_empty())
        .map(|p| {
            let digits: String = p.chars().take_while(char::is_ascii_digit).collect();
            (digits.parse().unwrap_or(0), p[digits.len()..].to_string())
        })
        .collect()
}

fn kev_first(a: &Value, b: &Value) -> std::cmp::Ordering {
    let key = |c: &Value| {
        (
            !c["kev"].as_bool().unwrap_or(false),
            -(c["epss"].as_f64().unwrap_or(-1.0) * 1e6) as i64,
            -(c["cvss"].as_f64().unwrap_or(-1.0) * 1e3) as i64,
        )
    };
    key(a).cmp(&key(b)).then_with(|| s(a, &["cve_id"]).cmp(s(b, &["cve_id"])))
}

fn kev_chip(kev: bool) -> String {
    if kev { red("▲ KEV") } else { dim("     ") }
}

fn epss_chip(epss: Option<f64>) -> String {
    epss.map(|e| format!("EPSS {:>3.0}%", e * 100.0)).unwrap_or_else(|| " ".repeat(9))
}

fn confidence_note(confidence: &str) -> String {
    if confidence == "low" { yellow("uncertain detection") } else { dim(&format!("{confidence} confidence")) }
}

/// "Possible known vulnerabilities" section of the report panel: one block per
/// `vuln_*` check (KEV products first), product version → fix, then its top CVEs, KEV first.
pub fn vuln_lines(report: &Value) -> Vec<String> {
    let mut checks: Vec<&Value> = report["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| s(c, &["id"]).starts_with("vuln_"))
        .collect();
    if checks.is_empty() {
        return vec![];
    }
    checks.sort_by_key(|c| (-n(&c["evidence"]["kev_count"]), s(c, &["evidence", "product"]).to_string()));
    let width = inner();
    let mut lines = vec![rule("Possible known vulnerabilities")];
    let pv = &report["summary"]["posture"]["possible_vulns"];
    if pv.is_object() {
        let kev = n(&pv["kev"]);
        let kev_text = if kev > 0 { red(&format!("{kev} known exploited")) } else { dim("none known exploited") };
        lines.push(dim(&format!("{} products · {} CVEs · ", n(&pv["products"]), n(&pv["cves"]))) + &kev_text);
    }
    for c in checks {
        let ev = &c["evidence"];
        let mut cves: Vec<&Value> = ev["cves"].as_array().into_iter().flatten().collect();
        cves.sort_by(|a, b| kev_first(a, b));
        let fix = cves
            .iter()
            .map(|c| s(c, &["fixed_version"]))
            .filter(|f| !f.is_empty())
            .max_by_key(|f| version_key(f))
            .map(|f| green(&format!("→ {f}")))
            .unwrap_or_else(|| dim("→ no fix recorded"));
        let name = format!("{} {}", s(ev, &["product"]), s(ev, &["version"]));
        lines.push(format!(
            "{} {}  {}  {}",
            ui::severity(s(c, &["severity"])),
            bold(&clip(&name, width.saturating_sub(48).max(12))),
            fix,
            confidence_note(s(ev, &["confidence"]))
        ));
        let shown = 3;
        for cve in cves.iter().take(shown) {
            let cvss = cve["cvss"].as_f64().map(|v| format!("CVSS {v:>4.1}")).unwrap_or_else(|| " ".repeat(9));
            lines.push(format!(
                "{}{}  {}  {}  {}",
                " ".repeat(11),
                pad(s(cve, &["cve_id"]), 16),
                kev_chip(cve["kev"].as_bool().unwrap_or(false)),
                dim(&epss_chip(cve["epss"].as_f64())),
                dim(&cvss)
            ));
        }
        let more = cves.len().saturating_sub(shown) as i64 + n(&ev["more"]);
        if more > 0 {
            lines.push(format!("{}{}", " ".repeat(11), dim(&format!("+ {more} more CVEs in the full report"))));
        }
    }
    lines.push(dim(&clip("Matched by version number only; confirm the version you run before acting.", width)));
    lines
}

/// Panel body for `vulncult exposure <CVE>`: each affected site, its detected version and fix.
pub fn exposure_lines(data: &Value) -> Vec<String> {
    let width = inner();
    let sites: Vec<&Value> = data["sites"].as_array().into_iter().flatten().collect();
    let mut lines = vec![String::new()];
    if sites.is_empty() {
        lines.push(green("None of your sites' latest scans show an affected version."));
    } else {
        let host_w = sites.iter().map(|x| ui::width_of(s(x, &["hostname"]))).max().unwrap_or(8).clamp(8, width / 3);
        lines.push(dim(&format!("{} {} site(s) may run an affected version", "◆", sites.len())));
        lines.push(String::new());
        for site in sites {
            let fixed = opt(site, "fixed_version").map(|f| green(&format!("→ {f}"))).unwrap_or_else(|| dim("→ no fix recorded"));
            lines.push(format!(
                "{}  {} {}  {}  {}",
                bold(&pad(&clip(s(site, &["hostname"]), host_w), host_w)),
                s(site, &["product"]),
                s(site, &["version"]),
                fixed,
                confidence_note(s(site, &["confidence"]))
            ));
            lines.push(format!(
                "{}  {}",
                " ".repeat(host_w),
                dim(&format!("scanned {} · run {}", ui::ago(s(site, &["scanned_at"])), s(site, &["run_id"])))
            ));
        }
    }
    lines.push(String::new());
    lines.push(dim(&clip("Version-based match, not proven on the site. Confirm the version you run.", width)));
    lines.push(String::new());
    lines
}

pub fn exposure(api: &Api, cve: &str, json_out: bool) -> Result<()> {
    let cve = cve.trim().to_uppercase();
    let data = api.get(&format!("/api/v1/advisories/{}/exposure", urlencode(&cve)))?;
    if json_out {
        return print_json(&data);
    }
    println!("{}", panel(&format!("Exposure · {}", s(&data, &["cve_id"])), &exposure_lines(&data)));
    hint(&format!("`vulncult advisory {cve}` for the advisory itself"));
    Ok(())
}

// ---- MCP & diagnostics -----------------------------------------------------------

pub fn mcp_setup(api: &Api, local: bool, repo: Option<&str>) -> Result<()> {
    let endpoint = &api.endpoint;
    let mut lines = vec![String::new()];
    if local {
        let repo = repo.unwrap_or("/path/to/vulncult");
        lines.push(bold("Local server over stdio"));
        lines.push(dim(&format!("needs Python 3 and: pip install -r {repo}/claude-plugin/server/requirements.txt")));
        lines.push(String::new());
        lines.push(cyan(&format!("claude mcp add vulncult --env VULNCULT_API_URL={endpoint} \\")));
        lines.push(cyan(&format!("  --env VULNCULT_API_KEY=$VULNCULT_API_KEY -- python3 {repo}/mcp_server/server.py")));
        lines.push(String::new());
        lines.push(bold("Or the full plugin with slash commands"));
        lines.push(cyan(&format!("claude --plugin-dir {repo}/claude-plugin")));
    } else {
        lines.push(bold("Hosted server · nothing to install"));
        lines.push(String::new());
        lines.push(cyan(&format!("claude mcp add --transport http vulncult {endpoint}/mcp \\")));
        lines.push(cyan("  --header \"Authorization: Bearer $VULNCULT_API_KEY\""));
        lines.push(String::new());
        lines.push(bold("Other clients · .mcp.json"));
        let cfg = json!({"mcpServers": {"vulncult": {"type": "http", "url": format!("{endpoint}/mcp"), "headers": {"Authorization": "Bearer ${VULNCULT_API_KEY}"}}}});
        lines.extend(serde_json::to_string_pretty(&cfg)?.lines().map(|l| dim(l)));
    }
    lines.push(String::new());
    lines.push(rule("Tools your assistant gets"));
    let tools = [
        ("security_status", "every site's grade and trend"),
        ("scan_target", "authorized assessment"),
        ("get_scan / get_assessment_brief", "report and review brief"),
        ("compare_scans / target_history", "what changed, over time"),
        ("get_proof / share_proof / verify_receipt", "signed ledger evidence"),
        ("compliance_status", "compliance coverage"),
        ("search_advisories / get_advisory", "CVE, KEV and EPSS"),
    ];
    for (name, what) in tools {
        lines.push(format!("{} {}", violet(&pad(name, 42)), dim(what)));
    }
    lines.push(String::new());
    println!("{}", panel("Connect an AI assistant (MCP)", &lines));
    if !api.has_key() {
        hint("sign in first: `vulncult login`, then export VULNCULT_API_KEY for the commands above");
    }
    Ok(())
}

pub fn doctor(api: &Api) -> Result<i32> {
    let mut failures = 0;
    let mut lines = vec![String::new()];
    let width = inner();
    let mut row = |ok: bool, name: &str, detail: String| {
        if !ok {
            failures += 1;
        }
        lines.push(format!("{} {}  {}", ui::ok_mark(ok), pad(name, 12), dim(&clip(&detail, width - 16))));
    };
    row(true, "version", format!("vulncult {}", env!("CARGO_PKG_VERSION")));
    match api.get_public("/api/modules") {
        Ok(m) => row(true, "API", format!("{} · {} modules", api.endpoint, m["modules"].as_array().map(|a| a.len()).unwrap_or(0))),
        Err(e) => row(false, "API", format!("{}: {e}", api.endpoint)),
    }
    match client::key_source() {
        Some((source, key)) => row(true, "API key", format!("{} from {source}", client::mask(&key))),
        None => row(false, "API key", "none; run `vulncult login` or set VULNCULT_API_KEY".into()),
    }
    if api.has_key() {
        match api.get("/api/v1/usage") {
            Ok(u) => {
                let scopes: Vec<&str> = u["key"]["scopes"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
                let ok = scopes.contains(&"assess") && scopes.contains(&"reports");
                row(ok, "scopes", if ok { scopes.join(", ") } else { format!("{} (needs assess + reports)", scopes.join(", ")) });
                let rem = n(&u["limits"]["remaining_this_month"]);
                row(rem > 0, "quota", format!("{rem} requests left this month"));
            }
            Err(e) => row(false, "key check", e.to_string()),
        }
    }
    match api.get_public("/api/ledger/keys") {
        Ok(k) => row(k["keys"].as_array().map(|a| !a.is_empty()).unwrap_or(false), "ledger", "signing keys published".into()),
        Err(e) => row(false, "ledger", e.to_string()),
    }
    let mcp = reqwest::blocking::Client::new().post(api.url("/mcp")).header("Accept", "application/json, text/event-stream").send();
    match mcp {
        Ok(resp) if resp.status().as_u16() == 401 => row(true, "remote MCP", format!("{}/mcp · asks for a key, as it should", api.endpoint)),
        Ok(resp) if resp.status().is_success() || matches!(resp.status().as_u16(), 400 | 406) => row(true, "remote MCP", format!("{}/mcp", api.endpoint)),
        Ok(resp) => row(false, "remote MCP", format!("HTTP {} · the hosted MCP is not served here (use `vulncult mcp setup --local`)", resp.status())),
        Err(e) => row(false, "remote MCP", e.to_string()),
    }
    lines.push(String::new());
    lines.push(if failures == 0 { format!("{} {}", green("✔"), bold("All good.")) } else { format!("{} {}", yellow("!"), bold(&format!("{failures} item(s) need attention."))) });
    lines.push(String::new());
    println!("{}", panel("Health check", &lines));
    Ok(i32::from(failures > 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_parsing() {
        assert_eq!(host_of("https://WWW.Example.com:8443/a?b"), "www.example.com");
        assert_eq!(host_of("http://user@127.0.0.1:8099/"), "127.0.0.1");
        assert_eq!(host_of("example.com"), "example.com");
        assert_eq!(host_of("http://[::1]:80/"), "[::1]");
    }

    fn report(grade: Option<&str>, checks: Value) -> Value {
        json!({"summary": {"posture": {"grade": grade}}, "checks": checks})
    }

    #[test]
    fn grade_gate() {
        assert_eq!(fail_code(&report(Some("B"), json!([])), Some("C")), 0);
        assert_eq!(fail_code(&report(Some("D"), json!([])), Some("C")), 1);
        assert_eq!(fail_code(&report(None, json!([])), Some("F")), 1, "ungraded scans fail a grade gate");
        assert_eq!(fail_code(&report(Some("F"), json!([])), None), 0);
    }

    #[test]
    fn severity_gate_counts_only_proven() {
        let checks = json!([{"status": "warn", "severity": "critical"}, {"status": "fail", "severity": "medium"}]);
        assert_eq!(fail_code(&report(Some("C"), checks.clone()), Some("high")), 0);
        assert_eq!(fail_code(&report(Some("C"), checks), Some("medium")), 1);
    }

    #[test]
    fn loopback_detection() {
        assert!(is_loopback("http://127.0.0.1:8099"));
        assert!(is_loopback("http://app.localhost"));
        assert!(!is_loopback("https://example.com"));
    }

    #[test]
    fn streak_counts_history() {
        let r = report(Some("A"), json!([]));
        let hist = vec![json!({"grade": "B"}), json!({"grade": "A"}), json!({"grade": "D"})];
        assert_eq!(streak_line(&r, &hist).len(), 1);
        assert!(streak_line(&report(Some("C"), json!([])), &hist).is_empty());
    }

    fn vuln_report() -> Value {
        json!({"summary": {"posture": {"possible_vulns": {"products": 2, "cves": 3, "kev": 1}}}, "checks": [
            {"id": "vuln_nginx", "status": "warn", "severity": "high", "evidence": {
                "product": "nginx", "version": "1.24.0", "confidence": "low", "kev_count": 0, "more": 0,
                "cves": [{"cve_id": "CVE-2099-0002", "severity": "high", "cvss": 7.5, "kev": false, "epss": 0.62, "fixed_version": "1.25.0"}]}},
            {"id": "vuln_apache_httpd", "status": "warn", "severity": "critical", "evidence": {
                "product": "apache_httpd", "version": "2.4.49", "confidence": "high", "kev_count": 1, "more": 4,
                "cves": [
                    {"cve_id": "CVE-2099-0009", "severity": "critical", "cvss": 9.8, "kev": false, "epss": 0.2, "fixed_version": "2.4.60"},
                    {"cve_id": "CVE-2021-41773", "severity": "high", "cvss": 7.5, "kev": true, "epss": 0.97, "fixed_version": "2.4.51"}]}}
        ]})
    }

    #[test]
    fn vuln_lines_put_kev_first() {
        ui::init(true);
        let text = vuln_lines(&vuln_report()).join("\n");
        assert!(text.contains("Possible known vulnerabilities"));
        let apache = text.find("apache_httpd 2.4.49").expect("apache row");
        let nginx = text.find("nginx 1.24.0").expect("nginx row");
        assert!(apache < nginx, "product with a KEV CVE first:\n{text}");
        let kev = text.find("CVE-2021-41773").unwrap();
        assert!(kev < text.find("CVE-2099-0009").unwrap(), "KEV CVE first:\n{text}");
        assert!(text.contains("→ 2.4.60"), "fix is the highest fixed version:\n{text}");
        assert!(text.contains("KEV") && text.contains("EPSS"));
        assert!(text.contains("uncertain"), "low-confidence detection labelled:\n{text}");
        assert!(text.contains("+ 4 more"));
    }

    #[test]
    fn vuln_lines_empty_without_matches() {
        assert!(vuln_lines(&report(Some("A"), json!([]))).is_empty());
    }

    #[test]
    fn exposure_lines_list_sites() {
        ui::init(true);
        let data = json!({"cve_id": "CVE-2021-41773", "sites": [
            {"hostname": "a.acme.test", "run_id": "r1", "product": "apache_httpd", "version": "2.4.49",
             "fixed_version": "2.4.51", "confidence": "low", "scanned_at": "2026-12-01T10:00:00+00:00"}]});
        let text = exposure_lines(&data).join("\n");
        assert!(text.contains("a.acme.test") && text.contains("2.4.49") && text.contains("2.4.51"));
        assert!(text.contains("uncertain"));
        let none = exposure_lines(&json!({"cve_id": "CVE-1", "sites": []})).join("\n");
        assert!(none.contains("None of your sites"));
    }

}
