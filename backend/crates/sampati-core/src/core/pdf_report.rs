// SPDX-License-Identifier: AGPL-3.0-or-later
//! Self-contained pure-Rust PDF 1.4 compliance audit report renderer.
//!
//! Latin text uses the standard PDF Type1 fonts (Helvetica, Helvetica-Bold,
//! Courier), so Latin report layout is unchanged. Devanagari and the other
//! major Indian scripts (Bengali, Gurmukhi, Gujarati, Oriya, Tamil, Telugu,
//! Kannada, Malayalam) plus the rupee sign are shaped with HarfBuzz rules
//! and rendered with subsetted embedded Noto Sans fonts, with a ToUnicode
//! map so the text also extracts correctly. Characters in scripts that are
//! not supported yet are marked with `?`, counted, and flagged with a
//! visible report notice; they are never silently dropped.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::rc::Rc;

use flate2::Compression;
use flate2::write::ZlibEncoder;

use crate::core::exporters::{
    AuditReportData, AuditReportRow, EvidenceReference, EvidenceReferenceKind, ReportCitation,
};

const PAGE_W: f32 = 595.28;
const PAGE_H: f32 = 841.89;
const MARGIN_L: f32 = 40.0;
const MARGIN_R: f32 = 40.0;
const MARGIN_T: f32 = 42.0;
const MARGIN_B: f32 = 52.0;
const CONTENT_W: f32 = PAGE_W - MARGIN_L - MARGIN_R;

#[derive(Debug, Clone)]
pub struct PdfRenderOutput {
    pub bytes: Vec<u8>,
    pub page_count: usize,
    pub normalized_char_count: usize,
}

#[derive(Debug, Clone, Copy)]
enum Font {
    Regular,
    Bold,
    Mono,
}

impl Font {
    fn pdf_name(self) -> &'static str {
        match self {
            Self::Regular => "F1",
            Self::Bold => "F2",
            Self::Mono => "F3",
        }
    }

    /// Standard PDF Type1 AFM character width in 1/1000 em for printable ASCII.
    fn char_width_thousandths(self, ch: char) -> u16 {
        // Core 14 Type1 AFM widths for ASCII 0x20 (' ') through 0x7E ('~').
        const HELVETICA_WIDTHS: [u16; 95] = [
            278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556,
            556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667,
            667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722,
            667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500,
            556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278,
            556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
        ];
        const HELVETICA_BOLD_WIDTHS: [u16; 95] = [
            278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556,
            556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722,
            722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722,
            667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556,
            611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333,
            611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
        ];

        match self {
            Self::Mono => 600,
            Self::Regular => {
                let code = ch as u32;
                if (0x20..=0x7E).contains(&code) {
                    HELVETICA_WIDTHS[(code - 0x20) as usize]
                } else {
                    600
                }
            }
            Self::Bold => {
                let code = ch as u32;
                if (0x20..=0x7E).contains(&code) {
                    HELVETICA_BOLD_WIDTHS[(code - 0x20) as usize]
                } else {
                    650
                }
            }
        }
    }
}

/// Indian scripts rendered with embedded Unicode fonts in PDF exports.
///
/// Latin text keeps using the standard PDF Type1 fonts (Helvetica,
/// Helvetica-Bold, Courier) so existing Latin report layout is unchanged.
/// Runs in the scripts below are shaped with `rustybuzz` (a HarfBuzz port,
/// so conjuncts, matra reordering and mark positioning are correct) and
/// drawn with subsetted embedded TrueType fonts. A `ToUnicode` map is
/// written for every embedded font, so Hindi and other supported-script
/// text also survives copy/paste and text extraction from the PDF.
///
/// Bundled fonts: Noto Sans Devanagari, Bengali, Gurmukhi, Gujarati, Oriya,
/// Tamil, Telugu, Kannada and Malayalam (Regular and Bold) from the Noto
/// project (https://github.com/notofonts), Copyright Google LLC, licensed
/// under the SIL Open Font License 1.1. The OFL permits bundling and
/// embedding; the fonts themselves remain under the OFL and are not covered
/// by this crate's AGPL licence. Only the glyphs a report actually uses are
/// embedded in that report's PDF (subsetted at render time), and only for
/// scripts that appear in the report.
///
/// Scripts not listed here (for example Arabic/Urdu, Chinese, or Latin
/// Extended) are not rendered yet: those characters are marked with `?`,
/// counted, and flagged with a visible notice in the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum IndicScript {
    Devanagari,
    Bengali,
    Gurmukhi,
    Gujarati,
    Oriya,
    Tamil,
    Telugu,
    Kannada,
    Malayalam,
}

impl IndicScript {
    fn from_char(ch: char) -> Option<Self> {
        match ch as u32 {
            // Devanagari, Devanagari Extended, Devanagari Extended-A.
            0x0900..=0x097F | 0xA8E0..=0xA8FF | 0x11B00..=0x11B5F => Some(Self::Devanagari),
            0x0980..=0x09FF => Some(Self::Bengali),
            0x0A00..=0x0A7F => Some(Self::Gurmukhi),
            0x0A80..=0x0AFF => Some(Self::Gujarati),
            0x0B00..=0x0B7F => Some(Self::Oriya),
            0x0B80..=0x0BFF => Some(Self::Tamil),
            0x0C00..=0x0C7F => Some(Self::Telugu),
            0x0C80..=0x0CFF => Some(Self::Kannada),
            0x0D00..=0x0D7F => Some(Self::Malayalam),
            _ => None,
        }
    }

    fn font_data(self, bold: bool) -> &'static [u8] {
        // Noto Sans Indic fonts, SIL Open Font License 1.1 (see enum docs).
        match (self, bold) {
            (Self::Devanagari, false) => {
                include_bytes!("../../assets/fonts/NotoSansDevanagari-Regular.ttf")
            }
            (Self::Devanagari, true) => {
                include_bytes!("../../assets/fonts/NotoSansDevanagari-Bold.ttf")
            }
            (Self::Bengali, false) => {
                include_bytes!("../../assets/fonts/NotoSansBengali-Regular.ttf")
            }
            (Self::Bengali, true) => include_bytes!("../../assets/fonts/NotoSansBengali-Bold.ttf"),
            (Self::Gurmukhi, false) => {
                include_bytes!("../../assets/fonts/NotoSansGurmukhi-Regular.ttf")
            }
            (Self::Gurmukhi, true) => {
                include_bytes!("../../assets/fonts/NotoSansGurmukhi-Bold.ttf")
            }
            (Self::Gujarati, false) => {
                include_bytes!("../../assets/fonts/NotoSansGujarati-Regular.ttf")
            }
            (Self::Gujarati, true) => {
                include_bytes!("../../assets/fonts/NotoSansGujarati-Bold.ttf")
            }
            (Self::Oriya, false) => include_bytes!("../../assets/fonts/NotoSansOriya-Regular.ttf"),
            (Self::Oriya, true) => include_bytes!("../../assets/fonts/NotoSansOriya-Bold.ttf"),
            (Self::Tamil, false) => include_bytes!("../../assets/fonts/NotoSansTamil-Regular.ttf"),
            (Self::Tamil, true) => include_bytes!("../../assets/fonts/NotoSansTamil-Bold.ttf"),
            (Self::Telugu, false) => {
                include_bytes!("../../assets/fonts/NotoSansTelugu-Regular.ttf")
            }
            (Self::Telugu, true) => include_bytes!("../../assets/fonts/NotoSansTelugu-Bold.ttf"),
            (Self::Kannada, false) => {
                include_bytes!("../../assets/fonts/NotoSansKannada-Regular.ttf")
            }
            (Self::Kannada, true) => include_bytes!("../../assets/fonts/NotoSansKannada-Bold.ttf"),
            (Self::Malayalam, false) => {
                include_bytes!("../../assets/fonts/NotoSansMalayalam-Regular.ttf")
            }
            (Self::Malayalam, true) => {
                include_bytes!("../../assets/fonts/NotoSansMalayalam-Bold.ttf")
            }
        }
    }

    fn base_font_name(self, bold: bool) -> &'static str {
        match (self, bold) {
            (Self::Devanagari, false) => "NotoSansDevanagari",
            (Self::Devanagari, true) => "NotoSansDevanagari-Bold",
            (Self::Bengali, false) => "NotoSansBengali",
            (Self::Bengali, true) => "NotoSansBengali-Bold",
            (Self::Gurmukhi, false) => "NotoSansGurmukhi",
            (Self::Gurmukhi, true) => "NotoSansGurmukhi-Bold",
            (Self::Gujarati, false) => "NotoSansGujarati",
            (Self::Gujarati, true) => "NotoSansGujarati-Bold",
            (Self::Oriya, false) => "NotoSansOriya",
            (Self::Oriya, true) => "NotoSansOriya-Bold",
            (Self::Tamil, false) => "NotoSansTamil",
            (Self::Tamil, true) => "NotoSansTamil-Bold",
            (Self::Telugu, false) => "NotoSansTelugu",
            (Self::Telugu, true) => "NotoSansTelugu-Bold",
            (Self::Kannada, false) => "NotoSansKannada",
            (Self::Kannada, true) => "NotoSansKannada-Bold",
            (Self::Malayalam, false) => "NotoSansMalayalam",
            (Self::Malayalam, true) => "NotoSansMalayalam-Bold",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct EmbeddedFontKey {
    script: IndicScript,
    bold: bool,
}

fn embedded_font_has_glyph(key: EmbeddedFontKey, ch: char) -> bool {
    thread_local! {
        static CACHE: RefCell<HashMap<(EmbeddedFontKey, char), bool>> =
            RefCell::new(HashMap::new());
    }
    CACHE.with(|cache| {
        if let Some(hit) = cache.borrow().get(&(key, ch)) {
            return *hit;
        }
        let has_glyph = ttf_parser::Face::parse(key.script.font_data(key.bold), 0)
            .map(|face| face.glyph_index(ch).is_some())
            .unwrap_or(false);
        cache.borrow_mut().insert((key, ch), has_glyph);
        has_glyph
    })
}

#[derive(Debug, Clone, Copy)]
struct ShapedGlyph {
    glyph_id: u16,
    /// Byte offset of the source cluster in the shaped run text.
    cluster: u32,
    /// All metrics below are in thousandths of an em.
    x_advance: f32,
    x_offset: f32,
    y_offset: f32,
    /// Glyph advance width from the font `hmtx` table.
    width: f32,
}

#[derive(Debug)]
struct ShapedRun {
    glyphs: Vec<ShapedGlyph>,
    /// Total advance in thousandths of an em.
    advance: f32,
}

/// Shapes one embedded-font run with HarfBuzz rules (via `rustybuzz`).
/// Results are cached per thread because wrapping measures the same words
/// that drawing later renders.
fn shape_embedded_run(key: EmbeddedFontKey, text: &str) -> Rc<ShapedRun> {
    thread_local! {
        static CACHE: RefCell<HashMap<(EmbeddedFontKey, String), Rc<ShapedRun>>> =
            RefCell::new(HashMap::new());
    }
    CACHE.with(|cache| {
        if let Some(hit) = cache.borrow().get(&(key, text.to_string())) {
            return Rc::clone(hit);
        }
        let shaped = Rc::new(shape_embedded_run_uncached(key, text));
        let mut cache = cache.borrow_mut();
        if cache.len() >= 4096 {
            cache.clear();
        }
        cache.insert((key, text.to_string()), Rc::clone(&shaped));
        shaped
    })
}

fn shape_embedded_run_uncached(key: EmbeddedFontKey, text: &str) -> ShapedRun {
    let data = key.script.font_data(key.bold);
    let Some(face) = rustybuzz::Face::from_slice(data, 0) else {
        return ShapedRun {
            glyphs: Vec::new(),
            advance: 0.0,
        };
    };
    let scale = 1000.0 / (face.units_per_em() as f32).max(1.0);
    let ttf_face = ttf_parser::Face::parse(data, 0).ok();

    let mut buffer = rustybuzz::UnicodeBuffer::new();
    buffer.push_str(text);
    buffer.guess_segment_properties();
    let glyph_buffer = rustybuzz::shape(&face, &[], buffer);

    let mut glyphs = Vec::with_capacity(glyph_buffer.len());
    let mut advance = 0.0_f32;
    for (info, pos) in glyph_buffer
        .glyph_infos()
        .iter()
        .zip(glyph_buffer.glyph_positions())
    {
        let x_advance = pos.x_advance as f32 * scale;
        advance += x_advance;
        let width = ttf_face
            .as_ref()
            .and_then(|f| {
                f.glyph_hor_advance(ttf_parser::GlyphId(
                    u16::try_from(info.glyph_id).unwrap_or(0),
                ))
            })
            .map(|w| f32::from(w) * scale)
            .unwrap_or(x_advance);
        glyphs.push(ShapedGlyph {
            glyph_id: u16::try_from(info.glyph_id).unwrap_or(0),
            cluster: info.cluster,
            x_advance,
            x_offset: pos.x_offset as f32 * scale,
            y_offset: pos.y_offset as f32 * scale,
            width,
        });
    }
    ShapedRun { glyphs, advance }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunKind {
    Latin,
    Embedded(EmbeddedFontKey),
}

#[derive(Debug, Clone)]
struct TextRun {
    kind: RunKind,
    text: String,
}

fn push_run_text(runs: &mut Vec<TextRun>, kind: RunKind, text: &str) {
    if text.is_empty() {
        return;
    }
    if let Some(last) = runs.last_mut()
        && last.kind == kind
    {
        last.text.push_str(text);
        return;
    }
    runs.push(TextRun {
        kind,
        text: text.to_string(),
    });
}

/// Splits text into Latin (Type1) and embedded-font runs.
///
/// Returns `(runs, replaced_char_count)` where the count covers only
/// characters that had to be marked with `?` because no bundled font can
/// render them. Common punctuation is transliterated to ASCII equivalents
/// (as before, to keep Latin layout unchanged) and is not counted.
/// Supported Indian-script characters and the rupee sign are preserved
/// exactly and rendered with the embedded fonts.
fn prepare_text_runs(input: &str, font: Font) -> (Vec<TextRun>, usize) {
    let bold = matches!(font, Font::Bold);
    let mut runs: Vec<TextRun> = Vec::new();
    let mut replaced = 0usize;

    for ch in input.chars() {
        match ch {
            '\x20'..='\x7E' => push_run_text(&mut runs, RunKind::Latin, &ch.to_string()),
            '\n' | '\r' | '\t' | '\u{00A0}' => push_run_text(&mut runs, RunKind::Latin, " "),
            '₹' => {
                // Render the rupee sign with the surrounding script font
                // when there is one, otherwise Devanagari. Every bundled
                // Noto Sans Indic font carries U+20B9.
                let script = match runs.last().map(|r| r.kind) {
                    Some(RunKind::Embedded(key)) => key.script,
                    _ => IndicScript::Devanagari,
                };
                let key = EmbeddedFontKey { script, bold };
                if embedded_font_has_glyph(key, ch) {
                    push_run_text(&mut runs, RunKind::Embedded(key), "₹");
                } else {
                    push_run_text(&mut runs, RunKind::Latin, "INR ");
                }
            }
            '—' | '–' | '−' => push_run_text(&mut runs, RunKind::Latin, "-"),
            '‘' | '’' => push_run_text(&mut runs, RunKind::Latin, "'"),
            '“' | '”' => push_run_text(&mut runs, RunKind::Latin, "\""),
            '…' => push_run_text(&mut runs, RunKind::Latin, "..."),
            '•' | '·' => push_run_text(&mut runs, RunKind::Latin, "*"),
            '→' => push_run_text(&mut runs, RunKind::Latin, "->"),
            '←' => push_run_text(&mut runs, RunKind::Latin, "<-"),
            '≤' => push_run_text(&mut runs, RunKind::Latin, "<="),
            '≥' => push_run_text(&mut runs, RunKind::Latin, ">="),
            '×' => push_run_text(&mut runs, RunKind::Latin, "x"),
            '§' => push_run_text(&mut runs, RunKind::Latin, "Sec. "),
            '\u{200C}' | '\u{200D}' => {
                // Joiner controls only have meaning inside a shaped run.
                if let Some(last) = runs.last_mut()
                    && matches!(last.kind, RunKind::Embedded(_))
                {
                    last.text.push(ch);
                }
            }
            c if c.is_control() => {}
            c => {
                if let Some(script) = IndicScript::from_char(c) {
                    let key = EmbeddedFontKey { script, bold };
                    if embedded_font_has_glyph(key, c) {
                        push_run_text(&mut runs, RunKind::Embedded(key), &c.to_string());
                    } else {
                        push_run_text(&mut runs, RunKind::Latin, "?");
                        replaced += 1;
                    }
                } else if matches!(c as u32, 0x0300..=0x036F) {
                    // Combining mark: keep it with a shaped run, otherwise
                    // drop it (the base letter stays readable) and count it.
                    if let Some(last) = runs.last_mut()
                        && matches!(last.kind, RunKind::Embedded(_))
                    {
                        last.text.push(c);
                    } else {
                        replaced += 1;
                    }
                } else {
                    push_run_text(&mut runs, RunKind::Latin, "?");
                    replaced += 1;
                }
            }
        }
    }

    (runs, replaced)
}

fn run_width_thousandths(run: &TextRun, font: Font) -> f32 {
    match run.kind {
        RunKind::Latin => run
            .text
            .chars()
            .map(|c| f32::from(font.char_width_thousandths(c)))
            .sum(),
        RunKind::Embedded(key) => shape_embedded_run(key, &run.text).advance,
    }
}

/// True for characters that must never start a wrapped line: Indic vowel
/// signs, virama, nukta, anusvara and similar marks, plus joiners. The
/// Indic Unicode blocks share the ISCII layout, so mark positions are the
/// same offsets within every block.
fn is_cluster_continuation(ch: char) -> bool {
    let code = ch as u32;
    if matches!(
        code,
        0x0300..=0x036F | 0x200C | 0x200D | 0xA8E0..=0xA8F1 | 0x11B00..=0x11B09
    ) {
        return true;
    }
    if IndicScript::from_char(ch).is_some() {
        let offset = code & 0x7F;
        return matches!(
            offset,
            0x00..=0x03 | 0x3A..=0x4D | 0x51..=0x57 | 0x62..=0x63 | 0x70..=0x74
        );
    }
    false
}

/// Splits text into grapheme-like clusters that are safe line-break units:
/// a base character plus its marks, and consonants joined by a virama or
/// joiner stay in one cluster so shaping never breaks across lines.
fn split_cluster_atoms(text: &str) -> Vec<String> {
    let mut atoms = Vec::new();
    let mut current = String::new();
    let mut prev: Option<char> = None;
    for ch in text.chars() {
        let prev_is_joiner = prev.is_some_and(|p| {
            let code = p as u32;
            code == 0x200C
                || code == 0x200D
                || (IndicScript::from_char(p).is_some() && (code & 0x7F) == 0x4D)
        });
        if !current.is_empty() && !prev_is_joiner && !is_cluster_continuation(ch) {
            atoms.push(std::mem::take(&mut current));
        }
        current.push(ch);
        prev = Some(ch);
    }
    if !current.is_empty() {
        atoms.push(current);
    }
    atoms
}

/// Truncates text to a point width without splitting a cluster, appending
/// `...` when anything was cut.
fn truncate_to_width(text: &str, font: Font, font_size: f32, max_width_pt: f32) -> String {
    let (clean, _) = normalize_pdf_text(text);
    if measure_text_width(&clean, font, font_size) <= max_width_pt {
        return clean;
    }
    let ellipsis_w = measure_text_width("...", font, font_size);
    let mut out = String::new();
    let mut out_w = 0.0_f32;
    for atom in split_cluster_atoms(&clean) {
        let atom_w = measure_text_width(&atom, font, font_size);
        if out_w + atom_w + ellipsis_w > max_width_pt {
            break;
        }
        out.push_str(&atom);
        out_w += atom_w;
    }
    format!("{}...", out.trim_end())
}

/// One embedded font as used by a single report: the CIDs assigned to its
/// glyphs. A distinct CID is assigned per (glyph, source cluster) pair so
/// the `ToUnicode` map can reproduce the original text exactly even when
/// one glyph serves several different clusters.
#[derive(Debug, Default)]
struct UsedEmbeddedFont {
    resource_name: String,
    cid_by_glyph: BTreeMap<(u16, String), u16>,
    cid_glyph: BTreeMap<u16, u16>,
    cid_unicode: BTreeMap<u16, String>,
    cid_width: BTreeMap<u16, u16>,
}

impl UsedEmbeddedFont {
    fn cid_for(&mut self, glyph_id: u16, unicode: String, width_thousandths: f32) -> u16 {
        let key = (glyph_id, unicode);
        if let Some(cid) = self.cid_by_glyph.get(&key) {
            return *cid;
        }
        let next = self.cid_glyph.len() + 1;
        if next > 0xFFFE {
            // CID space exhausted (not reachable for report-sized text):
            // reuse the first CID rather than failing the export.
            return 1;
        }
        let cid = next as u16;
        self.cid_glyph.insert(cid, glyph_id);
        self.cid_unicode.insert(cid, key.1.clone());
        self.cid_width
            .insert(cid, width_thousandths.round().clamp(0.0, 65535.0) as u16);
        self.cid_by_glyph.insert(key, cid);
        cid
    }
}

fn measure_text_width(text: &str, font: Font, font_size: f32) -> f32 {
    let (runs, _) = prepare_text_runs(text, font);
    let total_thousandths: f32 = runs
        .iter()
        .map(|run| run_width_thousandths(run, font))
        .sum();
    total_thousandths * font_size / 1000.0
}

/// Prepares UTF-8 text for the PDF renderer.
///
/// Supported Indian-script characters and the rupee sign are preserved
/// exactly (they render with embedded fonts); common punctuation is
/// transliterated to ASCII equivalents. Returns
/// `(prepared_text, replaced_char_count)` where the count covers only
/// characters marked with `?` because no bundled font can render them.
/// Original UTF-8 data in `AuditReportData` is never mutated.
pub fn normalize_pdf_text(input: &str) -> (String, usize) {
    let (runs, replaced) = prepare_text_runs(input, Font::Regular);
    (runs.into_iter().map(|run| run.text).collect(), replaced)
}

fn escape_pdf_literal(ascii: &str) -> String {
    let mut escaped = String::with_capacity(ascii.len() + 8);
    for ch in ascii.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '(' => escaped.push_str("\\("),
            ')' => escaped.push_str("\\)"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn wrap_text(text: &str, max_width_pt: f32, font: Font, font_size: f32) -> Vec<String> {
    // Prepare first so width measurement and wrapping see the same runs
    // (Latin transliteration, embedded-script text preserved) that drawing
    // will render, and never split multi-byte UTF-8 boundaries.
    let (clean, _) = normalize_pdf_text(text);
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return vec!["-".to_string()];
    }

    // Apply a small safety cushion (4%) to absorb minor glyph-metric variances
    // across PDF viewers (Poppler/Nimbus Sans, PDFium, Preview, Acrobat).
    let effective_max_w = (max_width_pt / 1.04).max(font_size * 2.0);
    let space_w = measure_text_width(" ", font, font_size);

    let mut lines = Vec::new();
    let mut current = String::new();
    let mut current_w = 0.0_f32;

    for word in trimmed.split_whitespace() {
        let word_w = measure_text_width(word, font, font_size);
        if word_w > effective_max_w {
            if !current.is_empty() {
                lines.push(std::mem::take(&mut current));
                current_w = 0.0;
            }
            // Split an over-long word at cluster boundaries so a matra,
            // virama conjunct or joiner sequence is never broken across
            // lines (which would change how the text shapes).
            for atom in split_cluster_atoms(word) {
                let atom_w = measure_text_width(&atom, font, font_size);
                if !current.is_empty() && current_w + atom_w > effective_max_w {
                    lines.push(std::mem::take(&mut current));
                    current_w = 0.0;
                }
                current.push_str(&atom);
                current_w += atom_w;
            }
        } else if current.is_empty() {
            current.push_str(word);
            current_w = word_w;
        } else if current_w + space_w + word_w <= effective_max_w {
            current.push(' ');
            current.push_str(word);
            current_w += space_w + word_w;
        } else {
            lines.push(std::mem::take(&mut current));
            current.push_str(word);
            current_w = word_w;
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push("-".to_string());
    }
    lines
}

fn count_report_normalizations(report: &AuditReportData) -> usize {
    let mut total = 0usize;
    let mut scan = |s: &str| {
        total += normalize_pdf_text(s).1;
    };

    scan(&report.metadata.organization_name);
    scan(&report.metadata.entity_name);
    scan(&report.metadata.entity_industry);
    scan(&report.metadata.entity_country);
    scan(&report.metadata.generated_by);
    if let Some(ref fw) = report.metadata.framework {
        scan(fw);
    }
    if let Some(ref ver) = report.metadata.framework_version {
        scan(ver);
    }
    for row in &report.rows {
        let f = &row.finding;
        scan(&f.framework);
        scan(&f.framework_version);
        scan(&f.control_id);
        scan(&f.control_title);
        scan(&f.severity);
        scan(&f.status);
        scan(&f.resource_id);
        scan(&f.reason);
        scan(&f.remediation);
        scan(&f.triage_note);
        if let Some(ref owner) = row.owner_name {
            scan(owner);
        }
        for c in &row.citations {
            scan(&c.source);
            scan(&c.clause);
        }
    }
    for ev in &report.evidence_appendix {
        scan(&ev.reference_id);
        scan(&ev.evidence_type);
        scan(&ev.source);
        if let Some(ref title) = ev.title {
            scan(title);
        }
        if let Some(ref res_id) = ev.resource_id {
            scan(res_id);
        }
        if let Some(ref res_name) = ev.resource_name {
            scan(res_name);
        }
        if let Some(ref sub) = ev.submitted_by {
            scan(sub);
        }
        if let Some(ref att) = ev.attestation {
            scan(att);
        }
    }
    total
}

struct PdfCanvas {
    pages: Vec<Vec<String>>,
    y: f32,
    embedded_fonts: BTreeMap<EmbeddedFontKey, UsedEmbeddedFont>,
}

impl PdfCanvas {
    fn new() -> Self {
        Self {
            pages: vec![Vec::new()],
            y: PAGE_H - MARGIN_T,
            embedded_fonts: BTreeMap::new(),
        }
    }

    fn current_ops(&mut self) -> &mut Vec<String> {
        self.pages.last_mut().expect("at least one page")
    }

    fn new_page(&mut self) {
        self.pages.push(Vec::new());
        self.y = PAGE_H - MARGIN_T;
    }

    fn ensure_space(&mut self, needed: f32) -> bool {
        if self.y - needed < MARGIN_B && !self.pages.last().is_none_or(Vec::is_empty) {
            self.new_page();
            true
        } else {
            false
        }
    }

    fn fill_rect(&mut self, x: f32, y_bottom: f32, w: f32, h: f32, rgb: (f32, f32, f32)) {
        self.current_ops().push(format!(
            "q {:.3} {:.3} {:.3} rg {:.2} {:.2} {:.2} {:.2} re f Q",
            rgb.0, rgb.1, rgb.2, x, y_bottom, w, h
        ));
    }

    fn stroke_rect(
        &mut self,
        x: f32,
        y_bottom: f32,
        w: f32,
        h: f32,
        rgb: (f32, f32, f32),
        line_w: f32,
    ) {
        self.current_ops().push(format!(
            "q {:.3} {:.3} {:.3} RG {:.2} w {:.2} {:.2} {:.2} {:.2} re S Q",
            rgb.0, rgb.1, rgb.2, line_w, x, y_bottom, w, h
        ));
    }

    fn draw_line(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, rgb: (f32, f32, f32), line_w: f32) {
        self.current_ops().push(format!(
            "q {:.3} {:.3} {:.3} RG {:.2} w {:.2} {:.2} m {:.2} {:.2} l S Q",
            rgb.0, rgb.1, rgb.2, line_w, x1, y1, x2, y2
        ));
    }

    fn draw_text(
        &mut self,
        x: f32,
        y_baseline: f32,
        text: &str,
        font: Font,
        size: f32,
        rgb: (f32, f32, f32),
    ) {
        let ops = render_text_ops(
            &mut self.embedded_fonts,
            x,
            y_baseline,
            text,
            font,
            size,
            rgb,
        );
        self.current_ops().extend(ops);
    }

    fn draw_section_heading(&mut self, title: &str) {
        self.ensure_space(34.0);
        self.y -= 8.0;
        self.draw_text(MARGIN_L, self.y, title, Font::Bold, 11.5, NAVY_900);
        self.draw_line(
            MARGIN_L,
            self.y - 4.0,
            PAGE_W - MARGIN_R,
            self.y - 4.0,
            SAFFRON,
            1.2,
        );
        self.y -= 14.0;
    }

    fn draw_table_header(&mut self, cols: &[(&str, f32)]) {
        let header_h = 18.0;
        let y_bot = self.y - header_h;
        self.fill_rect(MARGIN_L, y_bot, CONTENT_W, header_h, NAVY_800);
        let mut x = MARGIN_L;
        for (label, width) in cols {
            self.draw_text(x + 4.0, y_bot + 5.5, label, Font::Bold, 7.5, WHITE);
            x += *width;
        }
        self.y = y_bot;
    }

    fn stamp_footers(&mut self, report_id: &str) {
        let total = self.pages.len();
        let short_id: String = report_id.chars().take(12).collect();
        // Rendered through the same run pipeline as body text so a
        // non-Latin report ID still renders instead of turning into '?'.
        let left_ops = render_text_ops(
            &mut self.embedded_fonts,
            MARGIN_L,
            28.0,
            &format!("Sampati Community Edition | Report ID: {short_id}"),
            Font::Regular,
            7.5,
            SLATE_600,
        );

        for (idx, ops) in self.pages.iter_mut().enumerate() {
            let page_num = idx + 1;
            let right_text = format!("Page {page_num} of {total}");
            let right_w = measure_text_width(&right_text, Font::Regular, 7.5);
            let right_x = (PAGE_W - MARGIN_R - right_w).max(MARGIN_L);
            let right_lit = escape_pdf_literal(&right_text);
            ops.push(format!(
                "q {:.3} {:.3} {:.3} RG 0.60 w {:.2} {:.2} m {:.2} {:.2} l S Q",
                BORDER.0,
                BORDER.1,
                BORDER.2,
                MARGIN_L,
                40.0,
                PAGE_W - MARGIN_R,
                40.0
            ));
            ops.extend(left_ops.iter().cloned());
            ops.push(format!(
                "BT /F1 7.5 Tf {:.3} {:.3} {:.3} rg 1 0 0 1 {:.2} 28.00 Tm ({}) Tj ET",
                SLATE_600.0, SLATE_600.1, SLATE_600.2, right_x, right_lit
            ));
        }
    }

    fn encode_pdf(self) -> Result<(Vec<u8>, usize), String> {
        let page_count = self.pages.len();
        // Object layout:
        // 1: Catalog, 2: Pages, 3: F1 Helvetica, 4: F2 Helvetica-Bold, 5: F3 Courier
        // Then six objects per embedded font actually used, then a
        // content/page pair per page.
        let mut objects: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut next_id = 6usize;

        let mut font_resources = String::from("/F1 3 0 R /F2 4 0 R /F3 5 0 R");
        for (key, used) in &self.embedded_fonts {
            let type0_id = next_id;
            objects.extend(build_embedded_font_objects(
                *key,
                used,
                type0_id,
                next_id + 1,
                next_id + 2,
                next_id + 3,
                next_id + 4,
                next_id + 5,
            )?);
            font_resources.push_str(&format!(" /{} {} 0 R", used.resource_name, type0_id));
            next_id += 6;
        }

        let first_content_id = next_id;
        let mut kid_refs = Vec::with_capacity(page_count);
        for i in 0..page_count {
            kid_refs.push(format!("{} 0 R", first_content_id + i * 2 + 1));
        }

        objects.push((1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()));
        objects.push((
            2,
            format!(
                "<< /Type /Pages /Kids [{}] /Count {} >>",
                kid_refs.join(" "),
                page_count
            )
            .into_bytes(),
        ));
        objects.push((
            3,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        ));
        objects.push((
            4,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        ));
        objects.push((
            5,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        ));

        for (i, ops) in self.pages.into_iter().enumerate() {
            let content_id = first_content_id + i * 2;
            let page_id = content_id + 1;
            let stream_raw = ops.join("\n");
            objects.push((content_id, stream_object("", stream_raw.as_bytes())?));

            let page_obj = format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {:.2} {:.2}] /Resources << /Font << {} >> >> /Contents {} 0 R >>",
                PAGE_W, PAGE_H, font_resources, content_id
            );
            objects.push((page_id, page_obj.into_bytes()));
        }

        objects.sort_by_key(|(obj_id, _)| *obj_id);
        let total_objs = objects.iter().map(|(obj_id, _)| *obj_id).max().unwrap_or(0) + 1;

        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

        let mut offsets = vec![0usize; total_objs];
        for (obj_id, body) in &objects {
            offsets[*obj_id] = pdf.len();
            pdf.extend_from_slice(format!("{obj_id} 0 obj\n").as_bytes());
            pdf.extend_from_slice(body);
            pdf.extend_from_slice(b"\nendobj\n");
        }

        let xref_offset = pdf.len();
        pdf.extend_from_slice(format!("xref\n0 {total_objs}\n").as_bytes());
        pdf.extend_from_slice(b"0000000000 65535 f \n");
        for offset in offsets.iter().skip(1) {
            pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {total_objs} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n"
            )
            .as_bytes(),
        );

        Ok((pdf, page_count))
    }
}
/// Renders one line of text into PDF content-stream operators, advancing
/// across Latin and embedded-font runs on a shared baseline.
fn render_text_ops(
    embedded_fonts: &mut BTreeMap<EmbeddedFontKey, UsedEmbeddedFont>,
    x: f32,
    y_baseline: f32,
    text: &str,
    font: Font,
    size: f32,
    rgb: (f32, f32, f32),
) -> Vec<String> {
    let (runs, _) = prepare_text_runs(text, font);
    let mut ops = Vec::with_capacity(runs.len());
    let mut cursor = x;

    for run in &runs {
        match run.kind {
            RunKind::Latin => {
                let lit = escape_pdf_literal(&run.text);
                ops.push(format!(
                    "BT /{} {:.1} Tf {:.3} {:.3} {:.3} rg 1 0 0 1 {:.2} {:.2} Tm ({}) Tj ET",
                    font.pdf_name(),
                    size,
                    rgb.0,
                    rgb.1,
                    rgb.2,
                    cursor,
                    y_baseline,
                    lit
                ));
                cursor += run_width_thousandths(run, font) * size / 1000.0;
            }
            RunKind::Embedded(key) => {
                let shaped = shape_embedded_run(key, &run.text);
                if shaped.glyphs.is_empty() {
                    continue;
                }
                if !embedded_fonts.contains_key(&key) {
                    let resource_name = format!("F{}", 10 + embedded_fonts.len());
                    embedded_fonts.insert(
                        key,
                        UsedEmbeddedFont {
                            resource_name,
                            ..UsedEmbeddedFont::default()
                        },
                    );
                }
                let used = embedded_fonts
                    .get_mut(&key)
                    .expect("embedded font just inserted");

                // Map every glyph to the source cluster it came from: the
                // first glyph of a cluster carries the cluster text in the
                // ToUnicode map, the rest map to empty, so extraction
                // reproduces the original string.
                let mut boundaries: Vec<usize> =
                    shaped.glyphs.iter().map(|g| g.cluster as usize).collect();
                boundaries.sort_unstable();
                boundaries.dedup();
                let mut seen_clusters: HashSet<u32> = HashSet::new();
                let mut cids: Vec<u16> = Vec::with_capacity(shaped.glyphs.len());
                for glyph in &shaped.glyphs {
                    let unicode = if seen_clusters.insert(glyph.cluster) {
                        let start = glyph.cluster as usize;
                        let end = boundaries
                            .iter()
                            .copied()
                            .find(|b| *b > start)
                            .unwrap_or(run.text.len());
                        run.text.get(start..end).unwrap_or("").to_string()
                    } else {
                        String::new()
                    };
                    cids.push(used.cid_for(glyph.glyph_id, unicode, glyph.width));
                }

                // ActualText pins extraction/copy-paste to the original
                // string: shaped glyph spacing alone makes some extractors
                // insert spurious spaces between clusters.
                let mut actual_text_hex = String::new();
                for unit in run.text.encode_utf16() {
                    actual_text_hex.push_str(&format!("{unit:04X}"));
                }
                let mut op = format!(
                    "/Span << /ActualText <FEFF{actual_text_hex}> >> BDC BT /{} {:.1} Tf {:.3} {:.3} {:.3} rg 1 0 0 1 {:.2} {:.2} Tm ",
                    used.resource_name, size, rgb.0, rgb.1, rgb.2, cursor, y_baseline
                );
                let mut current_rise = 0.0_f32;
                let mut array_open = false;
                for (idx, glyph) in shaped.glyphs.iter().enumerate() {
                    let rise = glyph.y_offset * size / 1000.0;
                    if (rise - current_rise).abs() > 0.01 {
                        if array_open {
                            op.push_str("] TJ ");
                            array_open = false;
                        }
                        op.push_str(&format!("{rise:.2} Ts "));
                        current_rise = rise;
                    }
                    if !array_open {
                        op.push('[');
                        array_open = true;
                    }
                    // TJ adjustment (thousandths of an em, positive moves
                    // the pen backwards) that places this glyph at its
                    // shaped offset and lands the pen on the next advance.
                    let adjustment = if idx == 0 {
                        -glyph.x_offset
                    } else {
                        let prev = &shaped.glyphs[idx - 1];
                        prev.x_offset + prev.width - prev.x_advance - glyph.x_offset
                    };
                    if adjustment.abs() >= 0.05 {
                        op.push_str(&format!("{adjustment:.1} "));
                    }
                    op.push_str(&format!("<{:04X}> ", cids[idx]));
                }
                if array_open {
                    op.push_str("] TJ ");
                }
                if current_rise.abs() > 0.01 {
                    op.push_str("0 Ts ");
                }
                op.push_str("ET EMC");
                ops.push(op);
                cursor += shaped.advance * size / 1000.0;
            }
        }
    }

    ops
}

fn compress_stream(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(raw)
        .map_err(|e| format!("PDF zlib compression error: {e}"))?;
    encoder
        .finish()
        .map_err(|e| format!("PDF zlib finalize error: {e}"))
}

fn stream_object(dict_extra: &str, raw: &[u8]) -> Result<Vec<u8>, String> {
    let compressed = compress_stream(raw)?;
    let mut obj = Vec::with_capacity(compressed.len() + 96);
    obj.extend_from_slice(
        format!(
            "<< /Length {} /Filter /FlateDecode{} >>\nstream\n",
            compressed.len(),
            dict_extra
        )
        .as_bytes(),
    );
    obj.extend_from_slice(&compressed);
    obj.extend_from_slice(b"\nendstream");
    Ok(obj)
}

/// Deterministic six-letter subset tag (PDF requires `ABCDEF+FontName` for
/// subsetted fonts).
fn subset_tag(base_name: &str, glyph_ids: &[u16]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in base_name.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    for gid in glyph_ids {
        hash ^= u64::from(*gid);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut tag = String::with_capacity(6);
    let mut value = hash;
    for _ in 0..6 {
        tag.push((b'A' + (value % 26) as u8) as char);
        value /= 26;
    }
    tag
}

/// Builds the six PDF objects for one embedded font: Type0 font, CIDFont,
/// font descriptor, subsetted font file, ToUnicode CMap, CIDToGIDMap.
#[allow(clippy::too_many_arguments)]
fn build_embedded_font_objects(
    key: EmbeddedFontKey,
    used: &UsedEmbeddedFont,
    type0_id: usize,
    cidfont_id: usize,
    descriptor_id: usize,
    fontfile_id: usize,
    tounicode_id: usize,
    cidtogid_id: usize,
) -> Result<Vec<(usize, Vec<u8>)>, String> {
    let data = key.script.font_data(key.bold);
    let base_name = key.script.base_font_name(key.bold);

    // Subset the font to the glyphs this report uses; fall back to the full
    // font if subsetting ever fails so the export still renders.
    let mut glyph_ids: Vec<u16> = used.cid_glyph.values().copied().collect();
    glyph_ids.sort_unstable();
    glyph_ids.dedup();
    let mut remapper = subsetter::GlyphRemapper::new();
    remapper.remap(0);
    for gid in &glyph_ids {
        remapper.remap(*gid);
    }
    let (font_bytes, font_name, cid_to_gid): (Vec<u8>, String, BTreeMap<u16, u16>) =
        match subsetter::subset(data, 0, &remapper) {
            Ok(subset) => {
                let map = used
                    .cid_glyph
                    .iter()
                    .map(|(cid, gid)| (*cid, remapper.get(*gid).unwrap_or(0)))
                    .collect();
                (
                    subset,
                    format!("{}+{}", subset_tag(base_name, &glyph_ids), base_name),
                    map,
                )
            }
            Err(_) => (data.to_vec(), base_name.to_string(), used.cid_glyph.clone()),
        };

    // CIDToGIDMap: two big-endian bytes per CID, starting at CID 0.
    let max_cid = used.cid_glyph.keys().copied().max().unwrap_or(0);
    let mut cidtogid = vec![0u8; (usize::from(max_cid) + 1) * 2];
    for (cid, gid) in &cid_to_gid {
        let at = usize::from(*cid) * 2;
        cidtogid[at] = (gid >> 8) as u8;
        cidtogid[at + 1] = (gid & 0xFF) as u8;
    }

    // ToUnicode CMap so extraction and copy/paste return the original text.
    let mut cmap = String::from(
        "/CIDInit /ProcSet findresource begin\n\
         12 dict begin\n\
         begincmap\n\
         /CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n\
         /CMapName /Adobe-Identity-UCS def\n\
         /CMapType 2 def\n\
         1 begincodespacerange\n\
         <0000> <FFFF>\n\
         endcodespacerange\n",
    );
    let entries: Vec<(&u16, &String)> = used.cid_unicode.iter().collect();
    for chunk in entries.chunks(100) {
        cmap.push_str(&format!("{} beginbfchar\n", chunk.len()));
        for (cid, unicode) in chunk {
            let mut utf16_hex = String::new();
            for unit in unicode.encode_utf16() {
                utf16_hex.push_str(&format!("{unit:04X}"));
            }
            cmap.push_str(&format!("<{cid:04X}> <{utf16_hex}>\n"));
        }
        cmap.push_str("endbfchar\n");
    }
    cmap.push_str(
        "endcmap\n\
         CMapName currentdict /CMap defineresource pop\n\
         end\n\
         end\n",
    );

    // Glyph widths in thousandths of an em.
    let mut widths = String::new();
    for (cid, width) in &used.cid_width {
        widths.push_str(&format!("{cid} [{width}] "));
    }

    // Descriptor metrics, scaled to thousandths of an em.
    let (ascent, descent, cap_height, bbox) = match ttf_parser::Face::parse(data, 0) {
        Ok(face) => {
            let scale = 1000.0 / f32::from(face.units_per_em()).max(1.0);
            let scaled = |v: i16| (f32::from(v) * scale).round() as i32;
            let bb = face.global_bounding_box();
            (
                scaled(face.ascender()),
                scaled(face.descender()),
                face.capital_height().map(scaled).unwrap_or(700),
                format!(
                    "[{} {} {} {}]",
                    scaled(bb.x_min),
                    scaled(bb.y_min),
                    scaled(bb.x_max),
                    scaled(bb.y_max)
                ),
            )
        }
        Err(_) => (800, -200, 700, "[0 -200 1000 900]".to_string()),
    };

    let type0 = format!(
        "<< /Type /Font /Subtype /Type0 /BaseFont /{font_name} /Encoding /Identity-H \
         /DescendantFonts [{cidfont_id} 0 R] /ToUnicode {tounicode_id} 0 R >>"
    );
    let cidfont = format!(
        "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /{font_name} \
         /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> \
         /FontDescriptor {descriptor_id} 0 R /DW 1000 /W [{widths}] \
         /CIDToGIDMap {cidtogid_id} 0 R >>"
    );
    let descriptor = format!(
        "<< /Type /FontDescriptor /FontName /{font_name} /Flags 4 /FontBBox {bbox} \
         /ItalicAngle 0 /Ascent {ascent} /Descent {descent} /CapHeight {cap_height} \
         /StemV {} /FontFile2 {fontfile_id} 0 R >>",
        if key.bold { 120 } else { 80 }
    );

    Ok(vec![
        (type0_id, type0.into_bytes()),
        (cidfont_id, cidfont.into_bytes()),
        (descriptor_id, descriptor.into_bytes()),
        (
            fontfile_id,
            stream_object(&format!(" /Length1 {}", font_bytes.len()), &font_bytes)?,
        ),
        (tounicode_id, stream_object("", cmap.as_bytes())?),
        (cidtogid_id, stream_object("", &cidtogid)?),
    ])
}

type Rgb = (f32, f32, f32);

const NAVY_900: Rgb = (0.043, 0.098, 0.188);
const NAVY_800: Rgb = (0.063, 0.141, 0.263);
const SAFFRON: Rgb = (0.949, 0.639, 0.227);
const SAFFRON_BG: Rgb = (0.996, 0.965, 0.922);
const SAFFRON_TEXT: Rgb = (143.0 / 255.0, 81.0 / 255.0, 11.0 / 255.0);
const WHITE: Rgb = (1.0, 1.0, 1.0);
const ROW_ALT: Rgb = (0.973, 0.980, 0.988);
const BORDER: Rgb = (0.796, 0.835, 0.882);
const SLATE_600: Rgb = (0.278, 0.333, 0.412);
const SLATE_800: Rgb = (0.118, 0.161, 0.231);
const EMERALD: Rgb = (0.016, 0.471, 0.341);
const ROSE: Rgb = (0.745, 0.071, 0.235);
const AMBER: Rgb = (0.706, 0.325, 0.035);

fn status_color(status: &str) -> (f32, f32, f32) {
    match status {
        "pass" => EMERALD,
        "fail" => ROSE,
        "partial" => AMBER,
        _ => SLATE_600,
    }
}

fn format_citations_inline(citations: &[ReportCitation]) -> String {
    if citations.is_empty() {
        return "-".to_string();
    }
    citations
        .iter()
        .map(|c| {
            if c.clause.is_empty() {
                c.source.clone()
            } else if c.source.is_empty() {
                c.clause.clone()
            } else {
                format!("{}: {}", c.source, c.clause)
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn draw_header_and_metadata(canvas: &mut PdfCanvas, report: &AuditReportData, report_id: &str) {
    let banner_h = 54.0;
    let y_bot = canvas.y - banner_h;
    canvas.fill_rect(MARGIN_L, y_bot, CONTENT_W, banner_h, NAVY_900);
    canvas.fill_rect(MARGIN_L, y_bot, CONTENT_W, 3.0, SAFFRON);
    canvas.draw_text(
        MARGIN_L + 14.0,
        y_bot + 31.0,
        "Compliance Audit Report",
        Font::Bold,
        16.0,
        WHITE,
    );
    canvas.draw_text(
        MARGIN_L + 14.0,
        y_bot + 14.0,
        "Sampati Community Edition - Deterministic Control Assessment & Evidence Traceability",
        Font::Regular,
        8.5,
        (0.835, 0.878, 0.937),
    );
    canvas.y = y_bot - 10.0;

    let fw_label = match (
        &report.metadata.framework,
        &report.metadata.framework_version,
    ) {
        (Some(fw), Some(ver)) => format!("{fw} v{ver}"),
        (Some(fw), None) => fw.clone(),
        (None, _) => "All Frameworks".to_string(),
    };
    let status_label = report
        .metadata
        .status_filter
        .as_deref()
        .unwrap_or("All statuses");
    let org_display = if report.metadata.organization_name.is_empty() {
        "-"
    } else {
        &report.metadata.organization_name
    };
    let entity_display = if report.metadata.entity_name.is_empty() {
        "-"
    } else {
        &report.metadata.entity_name
    };
    let generated_at = report
        .metadata
        .generated_at
        .format("%Y-%m-%d %H:%M:%S UTC")
        .to_string();

    let readiness = crate::core::exporters::report_readiness(report);
    let readiness_label = if readiness.audit_ready {
        readiness.label.clone()
    } else {
        format!(
            "{} - {} of {} rows unknown",
            readiness.label,
            readiness.unknown_controls,
            report.rows.len()
        )
    };
    let unknown_label = format!(
        "{} ({:.1}%)",
        readiness.unknown_controls, readiness.unknown_share_percent
    );
    let meta_rows = [
        (
            "Readiness",
            readiness_label.as_str(),
            "Framework",
            fw_label.as_str(),
        ),
        ("Organization", org_display, "Status Scope", status_label),
        (
            "Entity",
            entity_display,
            "Unknown Rows",
            unknown_label.as_str(),
        ),
        (
            "Generated By",
            report.metadata.generated_by.as_str(),
            "Generated At",
            generated_at.as_str(),
        ),
        (
            "Industry / Country",
            &format!(
                "{} ({})",
                if report.metadata.entity_industry.is_empty() {
                    "-"
                } else {
                    &report.metadata.entity_industry
                },
                report.metadata.entity_country
            ),
            "Report ID",
            report_id,
        ),
    ];

    let box_h = (meta_rows.len() as f32) * 16.0 + 10.0;
    let box_y = canvas.y - box_h;
    canvas.fill_rect(MARGIN_L, box_y, CONTENT_W, box_h, ROW_ALT);
    canvas.stroke_rect(MARGIN_L, box_y, CONTENT_W, box_h, BORDER, 0.6);

    let half_w = CONTENT_W / 2.0;
    let mut row_y = canvas.y - 14.0;
    for (k1, v1, k2, v2) in meta_rows {
        canvas.draw_text(MARGIN_L + 8.0, row_y, k1, Font::Bold, 7.5, SLATE_600);
        let v1_trunc = truncate_to_width(v1, Font::Regular, 8.0, half_w - 84.0 - 6.0);
        canvas.draw_text(
            MARGIN_L + 84.0,
            row_y,
            &v1_trunc,
            Font::Regular,
            8.0,
            NAVY_900,
        );

        canvas.draw_text(
            MARGIN_L + half_w + 8.0,
            row_y,
            k2,
            Font::Bold,
            7.5,
            SLATE_600,
        );
        let val_font = if k2 == "Report ID" {
            Font::Mono
        } else {
            Font::Regular
        };
        let val_size = if k2 == "Report ID" { 7.0 } else { 8.0 };
        let v2_trunc = truncate_to_width(v2, val_font, val_size, half_w - 76.0 - 6.0);
        canvas.draw_text(
            MARGIN_L + half_w + 76.0,
            row_y,
            &v2_trunc,
            val_font,
            val_size,
            NAVY_900,
        );
        row_y -= 16.0;
    }
    canvas.y = box_y - 10.0;
}

fn draw_executive_summary(
    canvas: &mut PdfCanvas,
    report: &AuditReportData,
    normalized_chars: usize,
) {
    canvas.draw_section_heading("Executive Summary");

    let pass_total: usize = report
        .framework_summaries
        .iter()
        .map(|s| s.pass_count)
        .sum();
    let fail_total: usize = report
        .framework_summaries
        .iter()
        .map(|s| s.fail_count)
        .sum();
    let partial_total: usize = report
        .framework_summaries
        .iter()
        .map(|s| s.partial_count)
        .sum();
    let unknown_total: usize = report
        .framework_summaries
        .iter()
        .map(|s| s.unknown_count)
        .sum();

    let cards = [
        (
            "POSTURE SCORE",
            format!("{:.1}%", report.overall_posture_score),
            NAVY_900,
        ),
        (
            "TOTAL CONTROLS",
            report.total_controls.to_string(),
            NAVY_900,
        ),
        ("PASSING", pass_total.to_string(), EMERALD),
        ("FAILING", fail_total.to_string(), ROSE),
        ("PARTIAL", partial_total.to_string(), AMBER),
        ("UNKNOWN", unknown_total.to_string(), SLATE_600),
    ];

    let gap = 6.0;
    let card_w = (CONTENT_W - gap * (cards.len() as f32 - 1.0)) / cards.len() as f32;
    let card_h = 40.0;
    let card_y = canvas.y - card_h;

    for (idx, (label, val, color)) in cards.iter().enumerate() {
        let x = MARGIN_L + (idx as f32) * (card_w + gap);
        canvas.fill_rect(x, card_y, card_w, card_h, WHITE);
        canvas.stroke_rect(x, card_y, card_w, card_h, BORDER, 0.6);
        canvas.fill_rect(x, card_y + card_h - 3.0, card_w, 3.0, *color);
        canvas.draw_text(x + 6.0, card_y + 26.0, label, Font::Bold, 6.5, SLATE_600);
        canvas.draw_text(x + 6.0, card_y + 10.0, val, Font::Bold, 12.5, *color);
    }
    canvas.y = card_y - 10.0;

    // Severity breakdown across exported assessment rows
    let mut crit = 0usize;
    let mut high = 0usize;
    let mut med = 0usize;
    let mut low = 0usize;
    for row in &report.rows {
        match row.finding.severity.as_str() {
            "critical" => crit += 1,
            "high" => high += 1,
            "medium" => med += 1,
            _ => low += 1,
        }
    }
    let sev_line = format!(
        "Exported Rows: {}   |   Severity Breakdown:  Critical: {}   High: {}   Medium: {}   Low: {}   |   Evidence Appendix Items: {}",
        report.rows.len(),
        crit,
        high,
        med,
        low,
        report.evidence_appendix.len()
    );
    let bar_h = 20.0;
    let bar_y = canvas.y - bar_h;
    canvas.fill_rect(MARGIN_L, bar_y, CONTENT_W, bar_h, ROW_ALT);
    canvas.stroke_rect(MARGIN_L, bar_y, CONTENT_W, bar_h, BORDER, 0.5);
    canvas.draw_text(
        MARGIN_L + 8.0,
        bar_y + 6.5,
        &sev_line,
        Font::Bold,
        7.5,
        SLATE_800,
    );
    canvas.y = bar_y - 6.0;

    // Explicit accepted-risk, false-positive and denominator-exclusion counts (#216)
    let risk_line = format!(
        "Active Risk Decisions:  Accepted Risk: {}   |   False Positive: {}   |   Excluded Controls (Out of Denominator): {}",
        report.accepted_risk_count, report.false_positive_count, report.excluded_control_count
    );
    let risk_y = canvas.y - bar_h;
    canvas.fill_rect(MARGIN_L, risk_y, CONTENT_W, bar_h, ROW_ALT);
    canvas.stroke_rect(MARGIN_L, risk_y, CONTENT_W, bar_h, BORDER, 0.5);
    canvas.draw_text(
        MARGIN_L + 8.0,
        risk_y + 6.5,
        &risk_line,
        Font::Bold,
        7.5,
        SLATE_800,
    );
    canvas.y = risk_y - 8.0;

    if normalized_chars > 0 {
        let notice = format!(
            "Text Normalization Notice: {normalized_chars} character(s) use scripts that PDF export does not support yet and are marked as '?'. Supported scripts: Devanagari, Bengali, Gurmukhi, Gujarati, Oriya, Tamil, Telugu, Kannada and Malayalam. Export CSV or JSON to preserve the original UTF-8 text."
        );
        let lines = wrap_text(&notice, CONTENT_W - 16.0, Font::Regular, 7.5);
        let h = (lines.len() as f32) * 10.0 + 10.0;
        let y_bot = canvas.y - h;
        canvas.fill_rect(MARGIN_L, y_bot, CONTENT_W, h, SAFFRON_BG);
        canvas.stroke_rect(MARGIN_L, y_bot, CONTENT_W, h, SAFFRON, 0.8);
        let mut ty = canvas.y - 12.0;
        for line in &lines {
            canvas.draw_text(MARGIN_L + 8.0, ty, line, Font::Regular, 7.5, SAFFRON_TEXT);
            ty -= 10.0;
        }
        canvas.y = y_bot - 8.0;
    }
}

const SECTION_HEADING_H: f32 = 22.0;
const TABLE_HEADER_H: f32 = 18.0;

fn draw_controls_table(canvas: &mut PdfCanvas, rows: &[AuditReportRow]) {
    let cols: [(&str, f32); 4] = [
        ("Control / Status", 86.0),
        ("Title / Resource / Owner", 132.0),
        ("Evaluation, Remediation & Citations", 188.0),
        ("Evidence References", CONTENT_W - 86.0 - 132.0 - 188.0),
    ];

    if rows.is_empty() {
        canvas.draw_section_heading("Control Assessment Details");
        let h = 24.0;
        canvas.ensure_space(h + 4.0);
        let y_bot = canvas.y - h;
        canvas.fill_rect(MARGIN_L, y_bot, CONTENT_W, h, ROW_ALT);
        canvas.stroke_rect(MARGIN_L, y_bot, CONTENT_W, h, BORDER, 0.5);
        canvas.draw_text(
            MARGIN_L + 8.0,
            y_bot + 8.5,
            "No assessment rows match the selected framework or status scope.",
            Font::Regular,
            8.0,
            SLATE_600,
        );
        canvas.y = y_bot - 10.0;
        return;
    }

    let line_h = 9.5;
    let pad_y = 5.0;

    for (idx, row) in rows.iter().enumerate() {
        let f = &row.finding;
        let c0_lines = [
            wrap_text(&f.control_id, cols[0].1 - 8.0, Font::Bold, 7.5),
            vec![format!("Status: {}", f.status.to_uppercase())],
            vec![format!("Severity: {}", f.severity.to_uppercase())],
            wrap_text(&f.framework, cols[0].1 - 8.0, Font::Regular, 7.0),
        ]
        .concat();

        let owner_text = row
            .owner_name
            .as_deref()
            .or(f.owner_user_id.as_deref())
            .unwrap_or("Unassigned");
        let mut c1_lines = wrap_text(&f.control_title, cols[1].1 - 8.0, Font::Bold, 7.5);
        c1_lines.extend(wrap_text(
            &format!("Resource: {}", f.resource_id),
            cols[1].1 - 8.0,
            Font::Mono,
            6.8,
        ));
        c1_lines.extend(wrap_text(
            &format!("Owner: {owner_text}"),
            cols[1].1 - 8.0,
            Font::Regular,
            7.0,
        ));

        let mut c2_lines = wrap_text(
            &format!("Reason: {}", f.reason),
            cols[2].1 - 8.0,
            Font::Regular,
            7.2,
        );
        c2_lines.extend(wrap_text(
            &format!("Remediation: {}", f.remediation),
            cols[2].1 - 8.0,
            Font::Regular,
            7.2,
        ));
        c2_lines.extend(wrap_text(
            &format!("Citations: {}", format_citations_inline(&row.citations)),
            cols[2].1 - 8.0,
            Font::Regular,
            7.0,
        ));

        // Wrap each evidence reference as its own logical entry so its ID and
        // status tag ([expired] / [missing]) stay visually paired in the same color.
        let c3_lines: Vec<(String, Rgb)> = if row.is_unevaluated {
            wrap_text(
                "Unevaluated (no evidence)",
                cols[3].1 - 8.0,
                Font::Mono,
                6.8,
            )
            .into_iter()
            .map(|l| (l, SLATE_800))
            .collect()
        } else if row.evidence_references.is_empty() {
            vec![("None".to_string(), SLATE_800)]
        } else {
            let mut styled = Vec::new();
            for e in &row.evidence_references {
                let (label, color) = match e.kind {
                    EvidenceReferenceKind::Unresolved => {
                        (format!("{} [missing]", e.reference_id), ROSE)
                    }
                    EvidenceReferenceKind::Manual if e.expired => {
                        (format!("{} [expired]", e.reference_id), ROSE)
                    }
                    _ => (e.reference_id.clone(), SLATE_800),
                };
                for line in wrap_text(&label, cols[3].1 - 8.0, Font::Mono, 6.8) {
                    styled.push((line, color));
                }
            }
            styled
        };

        let max_lines = c0_lines
            .len()
            .max(c1_lines.len())
            .max(c2_lines.len())
            .max(c3_lines.len())
            .max(1);
        let row_h = (max_lines as f32) * line_h + pad_y * 2.0;

        if idx == 0 {
            // Keep section heading + table header + first row together so no
            // table header is stranded at the bottom of a page.
            canvas.ensure_space(SECTION_HEADING_H + TABLE_HEADER_H + row_h);
            canvas.draw_section_heading("Control Assessment Details");
            canvas.draw_table_header(&cols);
        } else if canvas.ensure_space(row_h) {
            canvas.draw_table_header(&cols);
        }

        let y_bot = canvas.y - row_h;
        if idx % 2 == 1 {
            canvas.fill_rect(MARGIN_L, y_bot, CONTENT_W, row_h, ROW_ALT);
        }
        canvas.stroke_rect(MARGIN_L, y_bot, CONTENT_W, row_h, BORDER, 0.4);

        let mut x = MARGIN_L;
        // Col 0
        let mut ty = canvas.y - pad_y - 7.5;
        for (li, line) in c0_lines.iter().enumerate() {
            let (font, size, color) = if li == 0 {
                (Font::Bold, 7.5, NAVY_900)
            } else if line.starts_with("Status:") {
                (Font::Bold, 7.2, status_color(&f.status))
            } else {
                (Font::Regular, 7.0, SLATE_600)
            };
            canvas.draw_text(x + 4.0, ty, line, font, size, color);
            ty -= line_h;
        }
        x += cols[0].1;

        // Col 1
        let mut ty = canvas.y - pad_y - 7.5;
        for (li, line) in c1_lines.iter().enumerate() {
            let (font, size, color) = if li == 0 {
                (Font::Bold, 7.5, NAVY_900)
            } else if line.starts_with("Resource:") {
                (Font::Mono, 6.8, SLATE_800)
            } else {
                (Font::Regular, 7.0, SLATE_600)
            };
            canvas.draw_text(x + 4.0, ty, line, font, size, color);
            ty -= line_h;
        }
        x += cols[1].1;

        // Col 2
        let mut ty = canvas.y - pad_y - 7.5;
        for line in &c2_lines {
            canvas.draw_text(x + 4.0, ty, line, Font::Regular, 7.2, SLATE_800);
            ty -= line_h;
        }
        x += cols[2].1;

        // Col 3
        let mut ty = canvas.y - pad_y - 7.5;
        for (line, color) in &c3_lines {
            canvas.draw_text(x + 4.0, ty, line, Font::Mono, 6.8, *color);
            ty -= line_h;
        }

        canvas.y = y_bot;
    }

    canvas.y -= 10.0;
}

fn draw_evidence_appendix(canvas: &mut PdfCanvas, appendix: &[EvidenceReference]) {
    let cols: [(&str, f32); 5] = [
        ("Reference ID", 104.0),
        ("Kind / Status", 72.0),
        ("Source / Resource / Document", 158.0),
        ("Timestamp / Expiry", 86.0),
        ("SHA-256 Hash", CONTENT_W - 104.0 - 72.0 - 158.0 - 86.0),
    ];

    if appendix.is_empty() {
        canvas.draw_section_heading("Evidence Reference Appendix");
        let h = 24.0;
        canvas.ensure_space(h + 4.0);
        let y_bot = canvas.y - h;
        canvas.fill_rect(MARGIN_L, y_bot, CONTENT_W, h, ROW_ALT);
        canvas.stroke_rect(MARGIN_L, y_bot, CONTENT_W, h, BORDER, 0.5);
        canvas.draw_text(
            MARGIN_L + 8.0,
            y_bot + 8.5,
            "No evidence records are referenced by the controls in this report.",
            Font::Regular,
            8.0,
            SLATE_600,
        );
        canvas.y = y_bot - 10.0;
        return;
    }

    let line_h = 9.0;
    let pad_y = 5.0;

    for (idx, ev) in appendix.iter().enumerate() {
        let c0 = wrap_text(&ev.reference_id, cols[0].1 - 8.0, Font::Mono, 6.8);

        let kind_str = match ev.kind {
            EvidenceReferenceKind::Collected => format!("collected ({})", ev.collection_status),
            EvidenceReferenceKind::Manual => format!("manual ({})", ev.collection_status),
            EvidenceReferenceKind::Unresolved => "unresolved (missing)".to_string(),
        };
        let c1 = wrap_text(&kind_str, cols[1].1 - 8.0, Font::Bold, 7.0);

        let src_detail = match ev.kind {
            EvidenceReferenceKind::Collected => {
                let res = ev.resource_id.as_deref().unwrap_or("-");
                format!("{} | {} | {}", ev.evidence_type, ev.source, res)
            }
            EvidenceReferenceKind::Manual => {
                let title = ev.title.as_deref().unwrap_or("-");
                let by = ev.submitted_by.as_deref().unwrap_or("-");
                let att = ev.attestation.as_deref().unwrap_or("");
                format!(
                    "{} | ref: {} | attested by: {} | attestation: {}",
                    title, ev.source, by, att
                )
            }
            EvidenceReferenceKind::Unresolved => {
                "Record not found in tenant evidence store".to_string()
            }
        };
        let c2 = wrap_text(&src_detail, cols[2].1 - 8.0, Font::Regular, 7.0);

        let mut ts_parts = Vec::new();
        if let Some(at) = ev.collected_at {
            ts_parts.push(format!("At: {}", at.format("%Y-%m-%d %H:%M UTC")));
        }
        if let Some(exp) = ev.expires_at {
            ts_parts.push(format!("Exp: {}", exp.format("%Y-%m-%d UTC")));
        }
        let ts_str = if ts_parts.is_empty() {
            "-".to_string()
        } else {
            ts_parts.join(" ")
        };
        let c3 = wrap_text(&ts_str, cols[3].1 - 8.0, Font::Regular, 6.8);

        let hash_str = ev.content_hash.as_deref().unwrap_or("missing");
        let c4 = wrap_text(hash_str, cols[4].1 - 8.0, Font::Mono, 6.5);

        let max_lines = c0
            .len()
            .max(c1.len())
            .max(c2.len())
            .max(c3.len())
            .max(c4.len())
            .max(1);
        let row_h = (max_lines as f32) * line_h + pad_y * 2.0;

        if idx == 0 {
            // Keep section heading + table header + first appendix row together.
            canvas.ensure_space(SECTION_HEADING_H + TABLE_HEADER_H + row_h);
            canvas.draw_section_heading("Evidence Reference Appendix");
            canvas.draw_table_header(&cols);
        } else if canvas.ensure_space(row_h) {
            canvas.draw_table_header(&cols);
        }

        let y_bot = canvas.y - row_h;
        if idx % 2 == 1 {
            canvas.fill_rect(MARGIN_L, y_bot, CONTENT_W, row_h, ROW_ALT);
        }
        canvas.stroke_rect(MARGIN_L, y_bot, CONTENT_W, row_h, BORDER, 0.4);

        type AppendixCell<'a> = (&'a [String], Font, f32, Rgb);
        let cols_data: [AppendixCell<'_>; 5] = [
            (&c0, Font::Mono, 6.8, NAVY_900),
            (
                &c1,
                Font::Bold,
                7.0,
                if ev.kind == EvidenceReferenceKind::Unresolved || ev.expired {
                    ROSE
                } else {
                    EMERALD
                },
            ),
            (&c2, Font::Regular, 7.0, SLATE_800),
            (&c3, Font::Regular, 6.8, SLATE_600),
            (
                &c4,
                Font::Mono,
                6.5,
                if ev.content_hash.is_none() {
                    ROSE
                } else {
                    SLATE_800
                },
            ),
        ];

        let mut x = MARGIN_L;
        for (col_idx, (lines, font, size, color)) in cols_data.iter().enumerate() {
            let mut ty = canvas.y - pad_y - 7.0;
            for line in *lines {
                canvas.draw_text(x + 4.0, ty, line, *font, *size, *color);
                ty -= line_h;
            }
            x += cols[col_idx].1;
        }

        canvas.y = y_bot;
    }
}

pub fn render_pdf_report(
    report: &AuditReportData,
    report_id: &str,
) -> Result<PdfRenderOutput, String> {
    let normalized_char_count = count_report_normalizations(report);
    let mut canvas = PdfCanvas::new();

    draw_header_and_metadata(&mut canvas, report, report_id);
    draw_executive_summary(&mut canvas, report, normalized_char_count);
    draw_controls_table(&mut canvas, &report.rows);
    draw_evidence_appendix(&mut canvas, &report.evidence_appendix);
    canvas.stamp_footers(report_id);

    let (bytes, page_count) = canvas.encode_pdf()?;
    Ok(PdfRenderOutput {
        bytes,
        page_count,
        normalized_char_count,
    })
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use serde_json::json;

    use super::*;
    use crate::core::exporters::ReportMetadata;
    use crate::db::FindingRow;

    fn sample_finding(control_id: &str, framework: &str, reason: &str) -> FindingRow {
        let now = Utc::now();
        FindingRow {
            id: format!("f-{control_id}"),
            org_id: "o1".to_string(),
            entity_id: "e1".to_string(),
            framework: framework.to_string(),
            framework_version: "2023".to_string(),
            control_id: control_id.to_string(),
            control_title: format!("Title for {control_id}"),
            severity: "high".to_string(),
            resource_id: "arn:aws:s3:::bucket".to_string(),
            status: "fail".to_string(),
            reason: reason.to_string(),
            remediation: "Remediate promptly.".to_string(),
            evidence_ids: vec![],
            details: json!({}),
            owner_user_id: None,
            triage_note: String::new(),
            due_date: None,
            decision_review_date: None,
            remediation_status: "open".to_string(),
            remediation_reason: String::new(),
            evidence_expires_at: None,
            stale_at: None,
            first_seen: now,
            last_seen: now,
        }
    }

    fn sample_report(
        rows: Vec<AuditReportRow>,
        appendix: Vec<EvidenceReference>,
    ) -> AuditReportData {
        AuditReportData {
            metadata: ReportMetadata {
                organization_name: "Acme India".to_string(),
                entity_name: "Acme BLR".to_string(),
                entity_industry: "FinTech".to_string(),
                entity_country: "IN".to_string(),
                org_id: "o1".to_string(),
                entity_id: "e1".to_string(),
                framework: Some("DPDP".to_string()),
                framework_version: Some("2023".to_string()),
                status_filter: None,
                generated_by: "admin@acme.in".to_string(),
                generated_at: Utc::now(),
            },
            framework_summaries: vec![],
            overall_posture_score: 0.0,
            total_controls: rows.len(),
            passing_controls: 0,
            manual_passing_controls: 0,
            accepted_risk_count: 0,
            false_positive_count: 0,
            excluded_control_count: 0,
            rows,
            evidence_appendix: appendix,
        }
    }

    #[test]
    fn test_wrap_text_uppercase_heavy_stays_within_column_width() {
        let col_inner_w = 188.0 - 8.0; // Column 3 usable width in Control Assessment Details
        let token = "token=superlongunbrokentoken0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789WWWWWWWWWWWWMMMMMM";
        for (font, size) in [(Font::Regular, 7.2), (Font::Bold, 7.5), (Font::Mono, 6.8)] {
            let lines = wrap_text(token, col_inner_w, font, size);
            assert!(lines.len() >= 2, "expected long token to wrap");
            for line in &lines {
                let measured = measure_text_width(line, font, size);
                assert!(
                    measured <= col_inner_w,
                    "wrapped line '{line}' measured {measured:.2}pt > {col_inner_w:.2}pt for {font:?}"
                );
            }
        }
    }

    #[test]
    fn test_wrap_text_and_renderer_safe_for_non_ascii_framework_and_utf8_inputs() {
        // Long multi-byte UTF-8 framework name, hash, and report ID must never panic
        let utf8_fw = "सुरक्षा-फ़्रेमवर्क-₹-2026-अतिरिक्त-लंबा-नाम-परीक्षण";
        let wrapped = wrap_text(utf8_fw, 78.0, Font::Regular, 7.0);
        assert!(!wrapped.is_empty());
        for line in &wrapped {
            assert!(!line.contains('?'), "Hindi must not become '?': {line}");
            assert!(measure_text_width(line, Font::Regular, 7.0) <= 78.0);
        }

        let row = AuditReportRow {
            finding: sample_finding("DPDP-UTF8", utf8_fw, "Penalty ₹250 Cr — “सुरक्षा” → ok…"),
            is_unevaluated: false,
            owner_name: Some("प्रिया नायर".to_string()),
            citations: vec![ReportCitation {
                source: "अधिनियम".to_string(),
                clause: "§ 8(5)".to_string(),
                excerpt: None,
            }],
            evidence_references: vec![EvidenceReference {
                reference_id: "manual:दस्तावेज़-001".to_string(),
                kind: EvidenceReferenceKind::Manual,
                evidence_type: "manual_upload".to_string(),
                source: "नीति-2026.pdf".to_string(),
                title: Some("वार्षिक सुरक्षा नीति".to_string()),
                resource_id: None,
                resource_name: None,
                collection_status: "expired".to_string(),
                collected_at: Some(Utc::now()),
                expires_at: Some(Utc::now()),
                submitted_by: Some("प्रिया@acme.in".to_string()),
                attestation: Some("मैं पुष्टि करती हूँ".to_string()),
                content_hash: Some("हैश-मान-1234567890".to_string()),
                expired: true,
            }],
        };
        let appendix = row.evidence_references.clone();
        let report = sample_report(vec![row], appendix);
        let rendered = render_pdf_report(&report, "रिपोर्ट-आईडी-1234567890").unwrap();
        assert!(rendered.bytes.starts_with(b"%PDF-1.4\n"));
        assert!(rendered.bytes.ends_with(b"%%EOF\n"));
        assert_eq!(rendered.normalized_char_count, 0);
        assert!(
            String::from_utf8_lossy(&rendered.bytes).contains("NotoSansDevanagari"),
            "Hindi report must embed the Devanagari font"
        );
    }

    #[test]
    fn test_table_pagination_does_not_strand_header_before_tall_first_row() {
        let tall_reason = "Long audit narrative sentence requiring many wrapped lines. ".repeat(28);
        let row = AuditReportRow {
            finding: sample_finding("DPDP-TALL", "DPDP", &tall_reason),
            is_unevaluated: false,
            owner_name: Some("Priya Nair".to_string()),
            citations: vec![],
            evidence_references: vec![],
        };

        let mut canvas = PdfCanvas::new();
        // Position cursor near bottom of page 1: enough room for a 18pt header (42pt left),
        // but NOT enough for heading + header + tall first row.
        canvas.y = MARGIN_B + 42.0;
        // Put a dummy op on page 1 so ensure_space recognizes page 1 as non-empty.
        canvas.draw_text(
            MARGIN_L,
            PAGE_H - MARGIN_T,
            "Prior content",
            Font::Regular,
            8.0,
            NAVY_900,
        );

        draw_controls_table(&mut canvas, &[row]);

        assert_eq!(canvas.pages.len(), 2, "table should move cleanly to page 2");
        let page1_ops = canvas.pages[0].join("\n");
        let page2_ops = canvas.pages[1].join("\n");
        assert!(
            !page1_ops.contains("Control / Status"),
            "table header must not be stranded on page 1 without its first data row"
        );
        assert!(
            page2_ops.contains("Control / Status") && page2_ops.contains("DPDP-TALL"),
            "page 2 must contain both the table header and the first data row"
        );
    }

    /// Decompresses every Flate stream in the PDF and concatenates the ones
    /// that are text (content streams and ToUnicode CMaps).
    fn extract_pdf_stream_text(pdf_bytes: &[u8]) -> String {
        use std::io::Read as _;

        let mut out = String::new();
        let mut pos = 0usize;
        while let Some(s_rel) = pdf_bytes[pos..].windows(7).position(|w| w == b"stream\n") {
            let stream_start = pos + s_rel + 7;
            let Some(e_rel) = pdf_bytes[stream_start..]
                .windows(10)
                .position(|w| w == b"\nendstream")
            else {
                break;
            };
            let compressed = &pdf_bytes[stream_start..stream_start + e_rel];
            let mut text = String::new();
            if flate2::read::ZlibDecoder::new(compressed)
                .read_to_string(&mut text)
                .is_ok()
            {
                out.push_str(&text);
                out.push('\n');
            }
            pos = stream_start + e_rel + 10;
        }
        out
    }

    #[test]
    fn test_normalize_preserves_supported_scripts_and_marks_unsupported() {
        let (norm, count) = normalize_pdf_text("₹500 — “सुरक्षा” → ok…");
        assert_eq!(count, 0, "supported text must not be replaced: {norm}");
        assert!(norm.contains("₹500"));
        assert!(norm.contains("सुरक्षा"));
        assert!(norm.contains("- \""));
        assert!(norm.contains("-> ok..."));
        assert!(!norm.contains('?'));

        // Scripts without a bundled font are still marked, never dropped.
        let (norm, count) = normalize_pdf_text("中文公司");
        assert_eq!(norm, "????");
        assert_eq!(count, 4);
    }

    #[test]
    fn test_shaping_forms_conjuncts_and_reorders_matra() {
        let key = EmbeddedFontKey {
            script: IndicScript::Devanagari,
            bold: false,
        };
        // ज्ञ is one conjunct glyph, not three codepoint glyphs.
        let conjunct = shape_embedded_run(key, "ज्ञ");
        assert_eq!(conjunct.glyphs.len(), 1);
        // सुरक्षा: क्षा collapses into a conjunct cluster.
        let suraksha = shape_embedded_run(key, "सुरक्षा");
        assert!(suraksha.glyphs.len() < "सुरक्षा".chars().count());
        assert!(suraksha.advance > 0.0);
        // हिंदी: the i-matra glyph is drawn before the consonant it follows
        // in logical order, and both share one cluster.
        let hindi = shape_embedded_run(key, "हिंदी");
        let face = ttf_parser::Face::parse(IndicScript::Devanagari.font_data(false), 0).unwrap();
        let ha_glyph = face.glyph_index('ह').unwrap().0;
        assert_eq!(hindi.glyphs[0].cluster, hindi.glyphs[1].cluster);
        assert_ne!(
            hindi.glyphs[0].glyph_id, ha_glyph,
            "i-matra must be reordered ahead of its consonant"
        );
    }

    #[test]
    fn test_hindi_org_name_and_mixed_script_report_embeds_font() {
        let mut finding = sample_finding(
            "DPDP-01",
            "DPDP",
            "नियंत्रण विफल हुआ — ₹250 करोड़ तक जुर्माना संभव है। Remediation pending.",
        );
        finding.control_title = "डेटा सुरक्षा नियंत्रण".to_string();
        finding.remediation = "एन्क्रिप्शन चालू करें और साक्ष्य जमा करें।".to_string();
        let row = AuditReportRow {
            finding,
            is_unevaluated: false,
            owner_name: Some("प्रिया नायर".to_string()),
            citations: vec![ReportCitation {
                source: "अधिनियम".to_string(),
                clause: "धारा 8(5)".to_string(),
                excerpt: None,
            }],
            evidence_references: vec![],
        };
        let mut report = sample_report(vec![row], vec![]);
        report.metadata.organization_name = "सुरक्षा भारत प्राइवेट लिमिटेड".to_string();
        report.metadata.entity_name = "मुंबई कार्यालय (Mumbai Office)".to_string();

        let rendered = render_pdf_report(&report, "report-hindi-1").unwrap();
        assert_eq!(
            rendered.normalized_char_count, 0,
            "Hindi text must not be normalized away"
        );
        let raw_pdf = String::from_utf8_lossy(&rendered.bytes);
        assert!(
            raw_pdf.contains("NotoSansDevanagari"),
            "regular font embedded"
        );
        assert!(
            raw_pdf.contains("NotoSansDevanagari-Bold"),
            "bold font embedded for the Hindi control title"
        );
        assert!(raw_pdf.contains("/Identity-H"));
        assert!(raw_pdf.contains("/ToUnicode"));
        // Subsetting keeps the export small instead of embedding whole fonts.
        assert!(
            rendered.bytes.len() < 120_000,
            "subsetted PDF should stay small, got {} bytes",
            rendered.bytes.len()
        );

        let stream_text = extract_pdf_stream_text(&rendered.bytes);
        assert!(
            !stream_text.contains("????"),
            "no question-mark substitution for Hindi text"
        );
        assert!(!stream_text.contains("Text Normalization Notice"));
        // ToUnicode carries the original clusters: क्षा = U+0915 U+094D
        // U+0937 U+093E, so extraction returns the Hindi text as written.
        assert!(
            stream_text.contains("0915094D0937093E"),
            "ToUnicode must map the क्षा conjunct cluster back to its text"
        );
    }

    #[test]
    fn test_all_supported_indic_scripts_embed_their_fonts() {
        let reason = "हिन्दी বাংলা ਪੰਜਾਬੀ ગુજરાતી ଓଡ଼ିଆ தமிழ் తెలుగు ಕನ್ನಡ മലയാളം";
        let row = AuditReportRow {
            finding: sample_finding("DPDP-SCRIPTS", "DPDP", reason),
            is_unevaluated: false,
            owner_name: Some("Owner".to_string()),
            citations: vec![],
            evidence_references: vec![],
        };
        let report = sample_report(vec![row], vec![]);
        let rendered = render_pdf_report(&report, "report-scripts-1").unwrap();
        assert_eq!(rendered.normalized_char_count, 0);
        let raw_pdf = String::from_utf8_lossy(&rendered.bytes);
        for font_name in [
            "NotoSansDevanagari",
            "NotoSansBengali",
            "NotoSansGurmukhi",
            "NotoSansGujarati",
            "NotoSansOriya",
            "NotoSansTamil",
            "NotoSansTelugu",
            "NotoSansKannada",
            "NotoSansMalayalam",
        ] {
            assert!(raw_pdf.contains(font_name), "{font_name} must be embedded");
        }
        let stream_text = extract_pdf_stream_text(&rendered.bytes);
        assert!(!stream_text.contains("????"));
    }

    #[test]
    fn test_wrap_long_hindi_word_breaks_at_cluster_boundaries() {
        let word = "अंतरराष्ट्रीयसुरक्षानियंत्रणप्रबंधनप्रणाली";
        let lines = wrap_text(word, 78.0, Font::Bold, 7.5);
        assert!(lines.len() >= 2, "long Hindi word must wrap");
        assert_eq!(lines.concat(), word, "wrapping must not lose characters");
        for line in &lines {
            assert!(measure_text_width(line, Font::Bold, 7.5) <= 78.0);
            let first = line.chars().next().unwrap();
            assert!(
                !is_cluster_continuation(first),
                "line must not start with a matra or mark: {line}"
            );
            assert!(!line.contains('?'));
        }
    }

    #[test]
    fn test_latin_only_report_embeds_no_unicode_font() {
        let row = AuditReportRow {
            finding: sample_finding("DPDP-01", "DPDP", "Plain Latin reason."),
            is_unevaluated: false,
            owner_name: Some("Priya Nair".to_string()),
            citations: vec![],
            evidence_references: vec![],
        };
        let report = sample_report(vec![row], vec![]);
        let rendered = render_pdf_report(&report, "report-latin-1").unwrap();
        assert_eq!(rendered.normalized_char_count, 0);
        let raw_pdf = String::from_utf8_lossy(&rendered.bytes);
        assert!(!raw_pdf.contains("NotoSans"));
        assert!(!raw_pdf.contains("/Type0"));
        let stream_text = extract_pdf_stream_text(&rendered.bytes);
        assert!(stream_text.contains("(Acme India)"));
    }

    #[test]
    fn test_unsupported_script_marks_question_mark_and_shows_notice() {
        let row = AuditReportRow {
            finding: sample_finding("DPDP-01", "DPDP", "Reason."),
            is_unevaluated: false,
            owner_name: None,
            citations: vec![],
            evidence_references: vec![],
        };
        let mut report = sample_report(vec![row], vec![]);
        report.metadata.organization_name = "中文公司".to_string();
        let rendered = render_pdf_report(&report, "report-unsupported-1").unwrap();
        assert!(rendered.normalized_char_count >= 4);
        let stream_text = extract_pdf_stream_text(&rendered.bytes);
        assert!(stream_text.contains("????"));
        assert!(stream_text.contains("Text Normalization Notice"));
    }

    #[test]
    fn test_footer_right_alignment_stays_within_page_margins() {
        let mut canvas = PdfCanvas::new();
        canvas.new_page();
        canvas.stamp_footers("report-1234567890");
        let page1_ops = canvas.pages[0].join("\n");
        let expected_w = measure_text_width("Page 1 of 2", Font::Regular, 7.5);
        let expected_x = PAGE_W - MARGIN_R - expected_w;
        assert!(
            page1_ops.contains(&format!("{expected_x:.2} 28.00 Tm (Page 1 of 2) Tj")),
            "footer Page X of Y should be flush right against PAGE_W - MARGIN_R"
        );
        assert!(expected_x + expected_w <= PAGE_W - MARGIN_R + 0.01);
    }
}
