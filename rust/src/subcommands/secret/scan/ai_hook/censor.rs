use super::message::censor_string;

/// `text` with every match censored by `censor_string`. The API matched the
/// serialized payload, so a match is also looked for JSON-unescaped.
pub fn censor_matches(text: &str, matches: &[String]) -> String {
    let mut needles: Vec<String> = matches
        .iter()
        .flat_map(|raw| {
            let decoded = serde_json::from_str::<String>(&format!("\"{raw}\""))
                .unwrap_or_else(|_| raw.clone());
            [decoded, raw.clone()]
        })
        .filter(|needle| !needle.is_empty())
        .collect();
    // Longest first, so a whole match goes before any match it contains.
    needles.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    needles.dedup();
    needles.iter().fold(text.to_string(), |text, needle| {
        text.replace(needle, &censor_string(needle))
    })
}
