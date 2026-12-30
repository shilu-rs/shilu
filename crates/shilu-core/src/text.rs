//! Unicode search forms paired with original evidence byte coordinates.
use std::ops::Range;

/// Only an unfinished final scalar may be discarded from a bounded read.
pub fn utf8_prefix(bytes: &[u8]) -> Result<&str, std::str::Utf8Error> {
    match std::str::from_utf8(bytes) {
        Err(e) if e.error_len().is_none() => std::str::from_utf8(&bytes[..e.valid_up_to()]),
        other => other,
    }
}

pub struct Folded {
    pub text: String,
    // Every output byte points to its original scalar. Expansions share a start.
    starts: Vec<usize>,
}
impl Folded {
    pub fn new(raw: &str) -> Self {
        let mut text = String::with_capacity(raw.len());
        let mut starts = Vec::new();
        if raw.is_ascii() {
            text.push_str(&raw.to_ascii_lowercase());
        } else {
            for (start, c) in raw.char_indices() {
                append(&mut text, c);
                starts.resize(text.len(), start);
            }
            starts.push(raw.len());
        }
        Self { text, starts }
    }
    pub fn raw(&self, hit: Range<usize>) -> Range<usize> {
        if self.starts.is_empty() {
            return hit;
        }
        let mut end = hit.end;
        while self.starts[end] == self.starts[end - 1] {
            end += 1;
        }
        self.starts[hit.start]..self.starts[end]
    }
}

pub fn fold(raw: &str) -> String {
    if raw.is_ascii() {
        return raw.to_ascii_lowercase();
    }
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        append(&mut out, c)
    }
    out
}

// Unicode 15.0.0 casefold exceptions after lowercase, with Latin and Greek
// canonical decompositions stripped of combining diacritics.
fn append(out: &mut String, c: char) {
    for ch in c.to_lowercase() {
        match ch {
            '\u{300}'..='\u{36f}' => (),
            'µ' => out.push('μ'),
            'ß' => out.push_str("ss"),
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' | 'ǎ' | 'ǟ' | 'ǡ' | 'ǻ' | 'ȁ'
            | 'ȃ' | 'ȧ' | 'ḁ' | 'ạ' | 'ả' | 'ấ' | 'ầ' | 'ẩ' | 'ẫ' | 'ậ' | 'ắ' | 'ằ' | 'ẳ' | 'ẵ'
            | 'ặ' => out.push('a'),
            'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' | 'ḉ' => out.push('c'),
            'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' | 'ȅ' | 'ȇ' | 'ȩ' | 'ḕ' | 'ḗ'
            | 'ḙ' | 'ḛ' | 'ḝ' | 'ẹ' | 'ẻ' | 'ẽ' | 'ế' | 'ề' | 'ể' | 'ễ' | 'ệ' => {
                out.push('e')
            }
            'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'İ' | 'ǐ' | 'ȉ' | 'ȋ' | 'ḭ' | 'ḯ'
            | 'ỉ' | 'ị' => out.push('i'),
            'ñ' | 'ń' | 'ņ' | 'ň' | 'ǹ' | 'ṅ' | 'ṇ' | 'ṉ' | 'ṋ' => out.push('n'),
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ō' | 'ŏ' | 'ő' | 'ơ' | 'ǒ' | 'ǫ' | 'ǭ' | 'ȍ' | 'ȏ'
            | 'ȫ' | 'ȭ' | 'ȯ' | 'ȱ' | 'ṍ' | 'ṏ' | 'ṑ' | 'ṓ' | 'ọ' | 'ỏ' | 'ố' | 'ồ' | 'ổ' | 'ỗ'
            | 'ộ' | 'ớ' | 'ờ' | 'ở' | 'ỡ' | 'ợ' => out.push('o'),
            'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' | 'ư' | 'ǔ' | 'ǖ' | 'ǘ'
            | 'ǚ' | 'ǜ' | 'ȕ' | 'ȗ' | 'ṳ' | 'ṵ' | 'ṷ' | 'ṹ' | 'ṻ' | 'ụ' | 'ủ' | 'ứ' | 'ừ' | 'ử'
            | 'ữ' | 'ự' => out.push('u'),
            'ý' | 'ÿ' | 'ŷ' | 'ȳ' | 'ẏ' | 'ẙ' | 'ỳ' | 'ỵ' | 'ỷ' | 'ỹ' => {
                out.push('y')
            }
            'ď' | 'ḋ' | 'ḍ' | 'ḏ' | 'ḑ' | 'ḓ' => out.push('d'),
            'ĝ' | 'ğ' | 'ġ' | 'ģ' | 'ǧ' | 'ǵ' | 'ḡ' => out.push('g'),
            'ĥ' | 'ȟ' | 'ḣ' | 'ḥ' | 'ḧ' | 'ḩ' | 'ḫ' | 'ẖ' => out.push('h'),
            'ĵ' | 'ǰ' => out.push('j'),
            'ķ' | 'ǩ' | 'ḱ' | 'ḳ' | 'ḵ' => out.push('k'),
            'ĺ' | 'ļ' | 'ľ' | 'ḷ' | 'ḹ' | 'ḻ' | 'ḽ' => out.push('l'),
            'ŉ' => out.push_str("ʼn"),
            'ŕ' | 'ŗ' | 'ř' | 'ȑ' | 'ȓ' | 'ṙ' | 'ṛ' | 'ṝ' | 'ṟ' => out.push('r'),
            'ś' | 'ŝ' | 'ş' | 'š' | 'ſ' | 'ș' | 'ṡ' | 'ṣ' | 'ṥ' | 'ṧ' | 'ṩ' | 'ẛ' => {
                out.push('s')
            }
            'ţ' | 'ť' | 'ț' | 'ṫ' | 'ṭ' | 'ṯ' | 'ṱ' | 'ẗ' => out.push('t'),
            'ŵ' | 'ẁ' | 'ẃ' | 'ẅ' | 'ẇ' | 'ẉ' | 'ẘ' => out.push('w'),
            'ź' | 'ż' | 'ž' | 'ẑ' | 'ẓ' | 'ẕ' => out.push('z'),
            'ǣ' | 'ǽ' => out.push('æ'),
            'ǯ' => out.push('ʒ'),
            'ǿ' => out.push('ø'),
            'ʹ' => out.push('ʹ'),
            ';' => out.push(';'),
            '΅' | '῁' | '῭' | '΅' => out.push('¨'),
            '·' => out.push('·'),
            'ΐ' | 'ί' | 'ϊ' | 'ἰ' | 'ἱ' | 'ἲ' | 'ἳ' | 'ἴ' | 'ἵ' | 'ἶ' | 'ἷ' | 'ὶ' | 'ί' | 'ι'
            | 'ῐ' | 'ῑ' | 'ῒ' | 'ΐ' | 'ῖ' | 'ῗ' => out.push('ι'),
            'ά' | 'ἀ' | 'ἁ' | 'ἂ' | 'ἃ' | 'ἄ' | 'ἅ' | 'ἆ' | 'ἇ' | 'ὰ' | 'ά' | 'ᾰ' | 'ᾱ' | 'ᾶ' => {
                out.push('α')
            }
            'έ' | 'ϵ' | 'ἐ' | 'ἑ' | 'ἒ' | 'ἓ' | 'ἔ' | 'ἕ' | 'ὲ' | 'έ' => {
                out.push('ε')
            }
            'ή' | 'ἠ' | 'ἡ' | 'ἢ' | 'ἣ' | 'ἤ' | 'ἥ' | 'ἦ' | 'ἧ' | 'ὴ' | 'ή' | 'ῆ' => {
                out.push('η')
            }
            'ΰ' | 'ϋ' | 'ύ' | 'ὐ' | 'ὑ' | 'ὒ' | 'ὓ' | 'ὔ' | 'ὕ' | 'ὖ' | 'ὗ' | 'ὺ' | 'ύ' | 'ῠ'
            | 'ῡ' | 'ῢ' | 'ΰ' | 'ῦ' | 'ῧ' => out.push('υ'),
            'ς' => out.push('σ'),
            'ό' | 'ὀ' | 'ὁ' | 'ὂ' | 'ὃ' | 'ὄ' | 'ὅ' | 'ὸ' | 'ό' => out.push('ο'),
            'ώ' | 'ὠ' | 'ὡ' | 'ὢ' | 'ὣ' | 'ὤ' | 'ὥ' | 'ὦ' | 'ὧ' | 'ὼ' | 'ώ' | 'ῶ' => {
                out.push('ω')
            }
            'ϐ' => out.push('β'),
            'ϑ' => out.push('θ'),
            'ϕ' => out.push('φ'),
            'ϖ' => out.push('π'),
            'ϰ' => out.push('κ'),
            'ϱ' | 'ῤ' | 'ῥ' => out.push('ρ'),
            'և' => out.push_str("եւ"),
            'ᲀ' => out.push('в'),
            'ᲁ' => out.push('д'),
            'ᲂ' => out.push('о'),
            'ᲃ' => out.push('с'),
            'ᲄ' | 'ᲅ' => out.push('т'),
            'ᲆ' => out.push('ъ'),
            'ᲇ' => out.push('ѣ'),
            'ᲈ' => out.push('ꙋ'),
            'ḃ' | 'ḅ' | 'ḇ' => out.push('b'),
            'ḟ' => out.push('f'),
            'ḿ' | 'ṁ' | 'ṃ' => out.push('m'),
            'ṕ' | 'ṗ' => out.push('p'),
            'ṽ' | 'ṿ' => out.push('v'),
            'ẋ' | 'ẍ' => out.push('x'),
            'ẚ' => out.push_str("aʾ"),
            'ᾀ' | 'ᾁ' | 'ᾂ' | 'ᾃ' | 'ᾄ' | 'ᾅ' | 'ᾆ' | 'ᾇ' | 'ᾲ' | 'ᾳ' | 'ᾴ' | 'ᾷ' => {
                out.push_str("αι")
            }
            'ᾐ' | 'ᾑ' | 'ᾒ' | 'ᾓ' | 'ᾔ' | 'ᾕ' | 'ᾖ' | 'ᾗ' | 'ῂ' | 'ῃ' | 'ῄ' | 'ῇ' => {
                out.push_str("ηι")
            }
            'ᾠ' | 'ᾡ' | 'ᾢ' | 'ᾣ' | 'ᾤ' | 'ᾥ' | 'ᾦ' | 'ᾧ' | 'ῲ' | 'ῳ' | 'ῴ' | 'ῷ' => {
                out.push_str("ωι")
            }
            '῍' | '῎' | '῏' => out.push('᾿'),
            '῝' | '῞' | '῟' => out.push('῾'),
            '`' => out.push('`'),
            '´' => out.push('´'),
            'ﬀ' => out.push_str("ff"),
            'ﬁ' => out.push_str("fi"),
            'ﬂ' => out.push_str("fl"),
            'ﬃ' => out.push_str("ffi"),
            'ﬄ' => out.push_str("ffl"),
            'ﬅ' | 'ﬆ' => out.push_str("st"),
            'ﬓ' => out.push_str("մն"),
            'ﬔ' => out.push_str("մե"),
            'ﬕ' => out.push_str("մի"),
            'ﬖ' => out.push_str("վն"),
            'ﬗ' => out.push_str("մխ"),
            _ => out.push(ch),
        }
    }
}

/// Split Han and kana by scalar and Thai by base plus combining marks.
/// Keep Korean words intact, including single-syllable nouns.
pub fn tokenize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut thai_base = false;
    for c in s.chars() {
        match c {
            '\u{e31}' | '\u{e34}'..='\u{e3a}' | '\u{e47}'..='\u{e4e}' => {
                if thai_base {
                    out.pop();
                    out.push(c);
                    out.push(' ');
                }
                continue;
            }
            '\u{300}'..='\u{36f}' => out.push(c),
            _ if unspaced(c) => {
                out.push(' ');
                out.push(c);
                out.push(' ')
            }
            _ if c.is_alphanumeric() => out.push(c),
            _ => out.push(' '),
        }
        thai_base = matches!(c, '\u{e01}'..='\u{e2e}');
    }
    out
}

pub fn unspaced(c: char) -> bool {
    matches!(c,
        '\u{3040}'..='\u{30ff}' | '\u{3400}'..='\u{9fff}' | '\u{e00}'..='\u{e7f}' |
        '\u{f900}'..='\u{faff}' | '\u{20000}'..='\u{323af}')
}
