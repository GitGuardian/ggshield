//! The text of a file whose encoding is not known.

use chardetng::{EncodingDetector, Iso2022JpDetection, Utf8Detection};
use encoding_rs::{Encoding, UTF_16BE, UTF_16LE};

const UTF_32LE_BOM: &[u8] = &[0xFF, 0xFE, 0, 0];

const UTF_32BE_BOM: &[u8] = &[0, 0, 0xFE, 0xFF];

/// Returns `bytes` as text, without a byte order mark, or `None` if they are not
/// text. UTF-16 and UTF-32 are recognized with or without a byte order mark. Valid
/// UTF-8 without NUL bytes is always read as UTF-8. Other text is read in the most
/// likely legacy encoding.
pub fn decode(bytes: &[u8]) -> Option<String> {
    // The byte order mark of UTF-32LE starts with the one of UTF-16LE.
    if let Some(content) = bytes.strip_prefix(UTF_32LE_BOM) {
        return decode_utf32(content, u32::from_le_bytes);
    }
    if let Some(content) = bytes.strip_prefix(UTF_32BE_BOM) {
        return decode_utf32(content, u32::from_be_bytes);
    }
    if let Some((encoding, length)) = Encoding::for_bom(bytes) {
        let (text, _) = encoding.decode_without_bom_handling(&bytes[length..]);
        return Some(text.into_owned());
    }
    if bytes.contains(&0) {
        return decode_with_nul(bytes);
    }
    if let Ok(text) = str::from_utf8(bytes) {
        return Some(text.to_string());
    }
    if is_mostly_binary(bytes) {
        return None;
    }
    let mut detector = EncodingDetector::new(Iso2022JpDetection::Deny);
    detector.feed(bytes, true);
    let encoding = detector.guess(None, Utf8Detection::Deny);
    let (text, _) = encoding.decode_without_bom_handling(bytes);
    Some(text.into_owned())
}

/// Returns `bytes`, which hold a NUL byte and no byte order mark, as UTF-32, UTF-16
/// or UTF-8 text, or `None` if they are none of these.
fn decode_with_nul(bytes: &[u8]) -> Option<String> {
    // A stray last byte must not prevent UTF-16 from being recognized.
    let whole_units = &bytes[..bytes.len() / 2 * 2];
    decode_utf32(bytes, u32::from_le_bytes)
        .or_else(|| decode_utf32(bytes, u32::from_be_bytes))
        .filter(|text| !text.contains('\0'))
        .or_else(|| decode_utf16(whole_units))
        .or_else(|| str::from_utf8(bytes).ok().map(str::to_string))
        .or_else(|| decode_other_utf16(whole_units))
}

/// Whether more than one byte in 20 is a control character that texts do not hold.
fn is_mostly_binary(bytes: &[u8]) -> bool {
    let controls = bytes
        .iter()
        .filter(|byte| is_binary_control(char::from(**byte)))
        .count();
    controls * 20 > bytes.len()
}

/// Whether `character` is an ASCII control character other than the ones for spaces,
/// backspaces and terminal colors.
fn is_binary_control(character: char) -> bool {
    character.is_ascii_control() && !"\t\n\r\x08\x0B\x0C\x1B".contains(character)
}

/// Returns UTF-16 text that is not mostly Latin, or `None` for other bytes.
fn decode_other_utf16(bytes: &[u8]) -> Option<String> {
    // The wrong byte order turns spaces, line ends and digits into other characters.
    [UTF_16LE, UTF_16BE]
        .into_iter()
        .filter_map(|encoding| encoding.decode_without_bom_handling_and_without_replacement(bytes))
        .filter(|text| !text.contains(is_binary_control))
        .max_by_key(|text| text.chars().filter(char::is_ascii).count())
        .filter(|text| text.contains(|character: char| character.is_ascii()))
        .map(|text| text.into_owned())
}

/// Returns `bytes` as the UTF-32 text whose code units `code_unit` reads, or `None`
/// if they are not valid UTF-32.
fn decode_utf32(bytes: &[u8], code_unit: fn([u8; 4]) -> u32) -> Option<String> {
    let (units, []) = bytes.as_chunks::<4>() else {
        return None;
    };
    units
        .iter()
        .map(|unit| char::from_u32(code_unit(*unit)))
        .collect()
}

/// Returns mostly Latin UTF-16 text without a byte order mark, or `None` for other bytes.
fn decode_utf16(bytes: &[u8]) -> Option<String> {
    let (units, []) = bytes.as_chunks::<2>() else {
        return None;
    };
    // In text that is mostly Latin, the high byte is 0 in at least half of the code
    // units, and the low byte is 0 only in the few NUL characters. Bytes padded with
    // NUL have zeros on both sides.
    let zeros = |index: usize| units.iter().filter(|unit| unit[index] == 0).count();
    let is_latin = |high: usize, low: usize| high * 2 >= units.len() && low * 4 <= units.len();
    let (first, second) = (zeros(0), zeros(1));
    let encoding = if is_latin(second, first) {
        UTF_16LE
    } else if is_latin(first, second) {
        UTF_16BE
    } else {
        return None;
    };
    encoding
        .decode_without_bom_handling_and_without_replacement(bytes)
        .map(|text| text.into_owned())
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    const TEXT: &str = "clé = é1\n";

    fn utf16(unit_bytes: fn(u16) -> [u8; 2]) -> Vec<u8> {
        TEXT.encode_utf16().flat_map(unit_bytes).collect()
    }

    fn utf32(unit_bytes: fn(u32) -> [u8; 4]) -> Vec<u8> {
        TEXT.chars()
            .flat_map(|character| unit_bytes(u32::from(character)))
            .collect()
    }

    /// GIVEN a text in a Unicode encoding, with or without a byte order mark
    /// WHEN it is decoded
    /// THEN the text is returned without the mark.
    #[parameterized(
        utf8 = { TEXT.as_bytes().to_vec(), b"\xEF\xBB\xBF" },
        utf16_le = { utf16(u16::to_le_bytes), b"\xFF\xFE" },
        utf16_be = { utf16(u16::to_be_bytes), b"\xFE\xFF" },
        utf32_le = { utf32(u32::to_le_bytes), b"\xFF\xFE\0\0" },
        utf32_be = { utf32(u32::to_be_bytes), b"\0\0\xFE\xFF" },
    )]
    fn unicode_is_recognized_with_or_without_a_mark(bytes: Vec<u8>, mark: &[u8]) {
        let marked = [mark, &bytes].concat();

        assert_eq!(decode(&bytes).as_deref(), Some(TEXT), "without a mark");
        assert_eq!(decode(&marked).as_deref(), Some(TEXT), "with a mark");
    }

    /// GIVEN a text that is not mostly Latin in UTF-16 without a byte order mark
    /// WHEN it is decoded
    /// THEN the text is returned.
    #[parameterized(
        little_endian = { u16::to_le_bytes },
        big_endian = { u16::to_be_bytes },
    )]
    fn utf16_that_is_not_latin_is_recognized(unit_bytes: fn(u16) -> [u8; 2]) {
        let text = "配置文件内容\n密钥一二三\n";
        let bytes: Vec<u8> = text.encode_utf16().flat_map(unit_bytes).collect();

        assert_eq!(decode(&bytes).as_deref(), Some(text));
    }

    /// GIVEN a UTF-16 text without a byte order mark that holds a NUL character or ends
    /// with a stray byte
    /// WHEN it is decoded
    /// THEN the text is returned, without NUL bytes between its characters.
    #[parameterized(
        stray_byte_le = { "key = 1\n", u16::to_le_bytes, b"\n" },
        stray_byte_be = { "key = 1\n", u16::to_be_bytes, b"\0" },
        nul_character_le = { "key = 1\0\n", u16::to_le_bytes, b"" },
        nul_character_be = { "key = 1\0\n", u16::to_be_bytes, b"" },
        stray_byte_not_latin = { "配置文件内容\n密钥一二三\n", u16::to_le_bytes, b"\n" },
    )]
    fn irregular_utf16_is_recognized(text: &str, unit_bytes: fn(u16) -> [u8; 2], stray: &[u8]) {
        let mut bytes: Vec<u8> = text.encode_utf16().flat_map(unit_bytes).collect();
        bytes.extend(stray);

        assert_eq!(decode(&bytes).as_deref(), Some(text));
    }

    /// GIVEN bytes that hold a NUL byte or control characters, or no bytes
    /// WHEN they are decoded
    /// THEN a text is kept, and bytes that are not text give nothing.
    #[parameterized(
        utf8_with_nul = { b"key = 1\0\nother = 2", Some("key = 1\0\nother = 2") },
        utf8_padded_with_nul = { b"key\0\0\0\0\0", Some("key\0\0\0\0\0") },
        binary = { b"\x7FELF\x02\x01\0\0\0\xFF\x80\x01", None },
        binary_without_nul = { b"\x01\x02\xFF\xFE\x03\x90\x81\x11", None },
        empty = { b"", Some("") },
    )]
    fn other_bytes_are_decoded_if_they_are_text(bytes: &[u8], expected: Option<&str>) {
        assert_eq!(decode(bytes).as_deref(), expected);
    }
}
