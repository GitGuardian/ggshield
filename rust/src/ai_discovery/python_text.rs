//! Values of agent files written as the Python ggshield writes them, where the
//! API receives a text: the `str()` of a JSON value, and the `str()` of a
//! `pathlib.Path`.

use std::path::{Component, Path, PathBuf};

use serde_json::{Number, Value};

/// The text that Python's `str()` gives for `value` as `json.loads` reads it:
/// a text as it is, `None`, `True` and `False`, numbers as Python writes them,
/// and lists and objects in Python's notation, such as `['a', 1]`.
pub fn python_str(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        value => python_repr(value),
    }
}

/// The text that Python's `repr()` gives for `value`.
fn python_repr(value: &Value) -> String {
    match value {
        Value::Null => "None".to_owned(),
        Value::Bool(true) => "True".to_owned(),
        Value::Bool(false) => "False".to_owned(),
        Value::Number(number) => python_number(number),
        Value::String(text) => python_string_repr(text),
        Value::Array(list) => {
            let items: Vec<String> = list.iter().map(python_repr).collect();
            format!("[{}]", items.join(", "))
        }
        Value::Object(object) => {
            let items: Vec<String> = object
                .iter()
                .map(|(key, value)| format!("{}: {}", python_string_repr(key), python_repr(value)))
                .collect();
            format!("{{{}}}", items.join(", "))
        }
    }
}

/// A number as Python writes it: an integer in digits, a float with the
/// shortest digits that read back as the same float, in scientific notation
/// below 1e-4 and from 1e16.
fn python_number(number: &Number) -> String {
    if number.is_i64() || number.is_u64() {
        return number.to_string();
    }
    let Some(float) = number.as_f64() else {
        return number.to_string();
    };
    // `{:e}` gives the shortest digits that read back as `float`, such as
    // `-1.25e-5`.
    let scientific = format!("{:e}", float.abs());
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let digits = mantissa.replace('.', "");
    let sign = if float.is_sign_negative() { "-" } else { "" };
    if !(-4..16).contains(&exponent) {
        let exponent_sign = if exponent < 0 { '-' } else { '+' };
        return format!("{sign}{mantissa}e{exponent_sign}{:02}", exponent.abs());
    }
    let (integer, fraction) = if exponent < 0 {
        let zeros = "0".repeat(usize::try_from(-exponent - 1).unwrap_or(0));
        ("0".to_owned(), format!("{zeros}{digits}"))
    } else {
        let point = usize::try_from(exponent + 1).unwrap_or(0);
        if digits.len() > point {
            (digits[..point].to_owned(), digits[point..].to_owned())
        } else {
            (format!("{digits:0<point$}"), "0".to_owned())
        }
    };
    format!("{sign}{integer}.{fraction}")
}

/// A text in quotes, as Python's `repr()` writes it: in single quotes, or in
/// double quotes when it holds a single quote and no double quote. Control
/// characters and the Unicode spaces other than the space are escaped.
fn python_string_repr(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut repr = String::with_capacity(text.len() + 2);
    repr.push(quote);
    for character in text.chars() {
        match character {
            '\\' => repr.push_str("\\\\"),
            '\t' => repr.push_str("\\t"),
            '\n' => repr.push_str("\\n"),
            '\r' => repr.push_str("\\r"),
            character if character == quote => {
                repr.push('\\');
                repr.push(character);
            }
            ' ' => repr.push(' '),
            character if character.is_control() || character.is_whitespace() => {
                let code = u32::from(character);
                if code <= 0xff {
                    repr.push_str(&format!("\\x{code:02x}"));
                } else if code <= 0xffff {
                    repr.push_str(&format!("\\u{code:04x}"));
                } else {
                    repr.push_str(&format!("\\U{code:08x}"));
                }
            }
            character => repr.push(character),
        }
    }
    repr.push(quote);
    repr
}

/// The text that Python's `str(Path(text))` gives for `path`: without `.`
/// parts, repeated separators and a trailing separator, with the separator of
/// the operating system. An empty path is `.`.
pub fn python_path(path: &Path) -> String {
    let parts: PathBuf = path
        .components()
        .filter(|component| *component != Component::CurDir)
        .collect();
    let text = parts.display().to_string();
    if text.is_empty() {
        return ".".to_owned();
    }
    // POSIX keeps exactly two leading slashes, and so does `pathlib`.
    let raw = path.to_string_lossy();
    if cfg!(unix) && raw.starts_with("//") && !raw.starts_with("///") {
        return format!("/{text}");
    }
    text
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use yare::parameterized;

    use super::*;

    /// GIVEN JSON values of each kind
    /// WHEN they are written as Python's `str()` writes them
    /// THEN each has Python's notation.
    #[parameterized(
        text = { json!("plain"), "plain" },
        null = { json!(null), "None" },
        boolean = { json!(true), "True" },
        integer = { json!(-12), "-12" },
        float = { json!(1.5), "1.5" },
        integral_float = { json!(100.0), "100.0" },
        small_float = { json!(0.00001), "1e-05" },
        large_float = { json!(1e16), "1e+16" },
        fixed_float = { json!(0.0001), "0.0001" },
        list = { json!(["string", null]), "['string', None]" },
        object = { json!({"a": 1, "b": [true]}), "{'a': 1, 'b': [True]}" },
        quotes = { json!(["it's", "say \"hi\"", "both ' \""]), r#"["it's", 'say "hi"', 'both \' "']"# },
        escapes = { json!(["a\\b\n", "\u{7}\u{a0}é"]), r"['a\\b\n', '\x07\xa0é']" },
    )]
    fn writes_values_as_python(value: Value, expected: &str) {
        assert_eq!(python_str(&value), expected);
    }

    /// GIVEN paths as settings files write them
    /// WHEN they are written as Python's `str(Path(…))` writes them
    /// THEN dots, repeated and trailing separators are dropped.
    #[cfg(unix)]
    #[parameterized(
        trailing = { "/home/me/app/", "/home/me/app" },
        repeated = { "/home//me/./app", "/home/me/app" },
        relative = { "./app", "app" },
        empty = { "", "." },
        two_slashes = { "//server/app", "//server/app" },
    )]
    fn writes_paths_as_python(path: &str, expected: &str) {
        assert_eq!(python_path(Path::new(path)), expected);
    }
}
