//! A line-level validator for the Prometheus text exposition format (0.0.4),
//! written from the format's grammar and independent of the code that renders it.
#![allow(dead_code, clippy::expect_used, clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, clippy::many_single_char_names, missing_docs)]

use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub struct Sample {
    pub name: String,
    pub labels: Vec<(String, String)>,
    pub value: f64,
}

impl Sample {
    pub fn label(&self, k: &str) -> Option<&str> {
        self.labels.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }
}

fn is_metric_name(s: &str) -> bool {
    let mut c = s.chars();
    c.next().is_some_and(|f| f.is_ascii_alphabetic() || f == '_' || f == ':') && c.all(|x| x.is_ascii_alphanumeric() || x == '_' || x == ':')
}

fn is_label_name(s: &str) -> bool {
    let mut c = s.chars();
    c.next().is_some_and(|f| f.is_ascii_alphabetic() || f == '_') && c.all(|x| x.is_ascii_alphanumeric() || x == '_') && !s.starts_with("__")
}

fn parse_value(s: &str) -> Result<f64, String> {
    match s {
        "+Inf" => Ok(f64::INFINITY),
        "-Inf" => Ok(f64::NEG_INFINITY),
        "NaN" => Ok(f64::NAN),
        _ => s.parse::<f64>().map_err(|_| format!("bad value {s:?}")),
    }
}

/// Parse the inside of a label set (`r` starts right after `{`). Returns the
/// labels and what follows the closing brace.
type Labels = Vec<(String, String)>;

fn parse_labels(r: &str) -> Result<(Labels, &str), String> {
    let b = r.as_bytes();
    let mut i = 0;
    let mut labels: Vec<(String, String)> = Vec::new();
    loop {
        if b.get(i) == Some(&b'}') {
            return Ok((labels, &r[i + 1..]));
        }
        let eq = r[i..].find('=').ok_or("label without =")? + i;
        let lname = &r[i..eq];
        if !is_label_name(lname) {
            return Err(format!("bad label name {lname:?}"));
        }
        if labels.iter().any(|(n, _)| n == lname) {
            return Err(format!("duplicate label {lname:?}"));
        }
        if b.get(eq + 1) != Some(&b'"') {
            return Err("label value is not quoted".into());
        }
        let mut j = eq + 2;
        let mut value = String::new();
        loop {
            let c = r[j..].chars().next().ok_or("unterminated label value")?;
            j += c.len_utf8();
            match c {
                '"' => break,
                '\\' => {
                    let n = r[j..].chars().next().ok_or("dangling backslash")?;
                    j += n.len_utf8();
                    value.push(match n {
                        '\\' => '\\',
                        '"' => '"',
                        'n' => '\n',
                        other => return Err(format!("bad escape \\{other}")),
                    });
                }
                '\n' => return Err("raw newline in label value".into()),
                c => value.push(c),
            }
        }
        labels.push((lname.to_owned(), value));
        match b.get(j) {
            Some(b',') => i = j + 1,
            Some(b'}') => return Ok((labels, &r[j + 1..])),
            other => return Err(format!("expected ',' or '}}' after a label value, got {other:?}")),
        }
    }
}

/// Parse `name{a="b",c="d"} value` into its parts.
fn parse_sample(line: &str) -> Result<Sample, String> {
    let name_end = line.find(['{', ' ']).ok_or("sample has no value")?;
    let name = &line[..name_end];
    if !is_metric_name(name) {
        return Err(format!("bad metric name {name:?}"));
    }
    let rest = &line[name_end..];
    let (labels, rest) = match rest.strip_prefix('{') {
        Some(r) => parse_labels(r)?,
        None => (Vec::new(), rest),
    };
    let rest = rest.strip_prefix(' ').ok_or("no space before value")?;
    let mut parts = rest.split(' ');
    let value = parse_value(parts.next().ok_or("no value")?)?;
    if let Some(ts) = parts.next() {
        ts.parse::<i64>().map_err(|_| format!("bad timestamp {ts:?}"))?;
    }
    if parts.next().is_some() {
        return Err("trailing fields".into());
    }
    Ok(Sample { name: name.to_owned(), labels, value })
}

/// Check `text` against the 0.0.4 grammar and the structural rules scrapers
/// rely on. Returns every sample, in order.
pub fn validate(text: &str) -> Result<Vec<Sample>, String> {
    if !text.is_empty() && !text.ends_with('\n') {
        return Err("exposition must end with a newline".into());
    }
    let mut types: BTreeMap<String, String> = BTreeMap::new();
    let mut helped: BTreeSet<String> = BTreeSet::new();
    let mut closed: BTreeSet<String> = BTreeSet::new();
    let mut current: Option<String> = None;
    let mut samples: Vec<Sample> = Vec::new();
    let mut seen_series: BTreeSet<(String, Vec<(String, String)>)> = BTreeSet::new();

    for (n, line) in text.lines().enumerate() {
        let at = |m: String| format!("line {}: {m}: {line:?}", n + 1);
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let (name, help) = rest.split_once(' ').ok_or_else(|| at("HELP without text".into()))?;
            if !is_metric_name(name) {
                return Err(at("bad HELP name".into()));
            }
            let mut it = help.chars();
            while let Some(c) = it.next() {
                if c == '\\' && !matches!(it.next(), Some('\\' | 'n')) {
                    return Err(at("bad escape in HELP".into()));
                }
            }
            if !helped.insert(name.to_owned()) {
                return Err(at("second HELP for one family".into()));
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let (name, kind) = rest.split_once(' ').ok_or_else(|| at("TYPE without a type".into()))?;
            if !is_metric_name(name) || !matches!(kind, "counter" | "gauge" | "histogram" | "summary" | "untyped") {
                return Err(at("bad TYPE".into()));
            }
            if types.insert(name.to_owned(), kind.to_owned()).is_some() {
                return Err(at("second TYPE for one family".into()));
            }
            if samples.iter().any(|s| family_of(&s.name, &types) == name) {
                return Err(at("TYPE after its samples".into()));
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let s = parse_sample(line).map_err(&at)?;
        let fam = family_of(&s.name, &types);
        if !types.contains_key(&fam) {
            return Err(at("sample without a TYPE line".into()));
        }
        if current.as_deref() != Some(fam.as_str()) {
            if let Some(prev) = current.take() {
                closed.insert(prev);
            }
            if closed.contains(&fam) {
                return Err(at("family's samples are not contiguous".into()));
            }
            current = Some(fam.clone());
        }
        if types.get(&fam).map(String::as_str) == Some("counter") && !(s.value.is_finite() && s.value >= 0.0) {
            return Err(at("counter must be a non-negative number".into()));
        }
        if !seen_series.insert((s.name.clone(), s.labels.clone())) {
            return Err(at("duplicate series".into()));
        }
        samples.push(s);
    }
    check_histograms(&types, &samples)?;
    Ok(samples)
}

fn family_of(name: &str, types: &BTreeMap<String, String>) -> String {
    for suffix in ["_bucket", "_sum", "_count"] {
        if let Some(base) = name.strip_suffix(suffix)
            && types.get(base).map(String::as_str) == Some("histogram")
        {
            return base.to_owned();
        }
    }
    name.to_owned()
}

type HistParts = (Vec<(f64, f64)>, Option<f64>, Option<f64>);

fn check_histograms(types: &BTreeMap<String, String>, samples: &[Sample]) -> Result<(), String> {
    for (fam, _) in types.iter().filter(|(_, k)| k.as_str() == "histogram") {
        let mut groups: BTreeMap<Vec<(String, String)>, HistParts> = BTreeMap::new();
        for s in samples.iter().filter(|s| family_of(&s.name, types) == *fam) {
            let key: Vec<_> = s.labels.iter().filter(|(n, _)| n != "le").cloned().collect();
            let g = groups.entry(key).or_default();
            if s.name.ends_with("_bucket") {
                let le = parse_value(s.label("le").ok_or(format!("{fam}: bucket without le"))?)?;
                g.0.push((le, s.value));
            } else if s.name.ends_with("_sum") {
                g.1 = Some(s.value);
            } else {
                g.2 = Some(s.value);
            }
        }
        for (labels, (buckets, sum, count)) in groups {
            let ctx = format!("{fam}{labels:?}");
            let (sum, count) = (sum.ok_or(format!("{ctx}: no _sum"))?, count.ok_or(format!("{ctx}: no _count"))?);
            if !sum.is_finite() || sum < 0.0 {
                return Err(format!("{ctx}: bad sum"));
            }
            if buckets.last().map(|b| b.0) != Some(f64::INFINITY) {
                return Err(format!("{ctx}: last bucket is not +Inf"));
            }
            if !buckets.windows(2).all(|w| w[0].0 < w[1].0 && w[0].1 <= w[1].1) {
                return Err(format!("{ctx}: buckets not increasing and cumulative"));
            }
            if buckets.last().map(|b| b.1) != Some(count) {
                return Err(format!("{ctx}: +Inf bucket != _count"));
            }
        }
    }
    Ok(())
}

/// First sample with this name and exactly these labels.
pub fn find<'a>(samples: &'a [Sample], name: &str, labels: &[(&str, &str)]) -> Option<&'a Sample> {
    samples
        .iter()
        .find(|s| s.name == name && s.labels.len() == labels.len() && labels.iter().all(|(k, v)| s.label(k) == Some(*v)))
}

/// Value of the series, or 0 if absent.
pub fn value(samples: &[Sample], name: &str, labels: &[(&str, &str)]) -> f64 {
    find(samples, name, labels).map_or(0.0, |s| s.value)
}
