// SPDX-License-Identifier: AGPL-3.0-or-later
//! Self-contained pure-Rust PDF 1.4 compliance audit report renderer.
//!
//! Uses standard PDF Type1 fonts (Helvetica, Helvetica-Bold, Courier) and
//! `flate2` FlateDecode compression with zero external font or binary
//! dependencies. Non-ASCII characters unsupported by Type1 ASCII/WinAnsi
//! encoding are explicitly normalized (never silently dropped), and a visible
//! report notice is rendered whenever normalization occurs.

use std::io::Write;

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

fn measure_text_width(text: &str, font: Font, font_size: f32) -> f32 {
    let total_thousandths: u32 = text
        .chars()
        .map(|c| u32::from(font.char_width_thousandths(c)))
        .sum();
    (total_thousandths as f32) * font_size / 1000.0
}

/// Normalizes UTF-8 text into printable ASCII safe for Type1 PDF fonts.
///
/// Returns `(normalized_text, replaced_char_count)`. Original UTF-8 data in
/// `AuditReportData` is never mutated.
pub fn normalize_pdf_text(input: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut replaced = 0usize;

    for ch in input.chars() {
        match ch {
            '\x20'..='\x7E' => out.push(ch),
            '\n' | '\r' | '\t' | '\u{00A0}' => out.push(' '),
            '₹' => {
                out.push_str("INR ");
                replaced += 1;
            }
            '—' | '–' | '−' => {
                out.push('-');
                replaced += 1;
            }
            '‘' | '’' => {
                out.push('\'');
                replaced += 1;
            }
            '“' | '”' => {
                out.push('"');
                replaced += 1;
            }
            '…' => {
                out.push_str("...");
                replaced += 1;
            }
            '•' | '·' => {
                out.push('*');
                replaced += 1;
            }
            '→' => {
                out.push_str("->");
                replaced += 1;
            }
            '←' => {
                out.push_str("<-");
                replaced += 1;
            }
            '≤' => {
                out.push_str("<=");
                replaced += 1;
            }
            '≥' => {
                out.push_str(">=");
                replaced += 1;
            }
            '×' => {
                out.push('x');
                replaced += 1;
            }
            '§' => {
                out.push_str("Sec. ");
                replaced += 1;
            }
            c if c.is_control() => {}
            _ => {
                out.push('?');
                replaced += 1;
            }
        }
    }

    (out, replaced)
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
    // Normalize first so width measurement and wrapping operate strictly on
    // printable ASCII and never panic on multi-byte UTF-8 boundaries.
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
            for ch in word.chars() {
                let ch_w = (f32::from(font.char_width_thousandths(ch))) * font_size / 1000.0;
                if !current.is_empty() && current_w + ch_w > effective_max_w {
                    lines.push(std::mem::take(&mut current));
                    current_w = 0.0;
                }
                current.push(ch);
                current_w += ch_w;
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
}

impl PdfCanvas {
    fn new() -> Self {
        Self {
            pages: vec![Vec::new()],
            y: PAGE_H - MARGIN_T,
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
        let (clean, _) = normalize_pdf_text(text);
        let lit = escape_pdf_literal(&clean);
        self.current_ops().push(format!(
            "BT /{} {:.1} Tf {:.3} {:.3} {:.3} rg 1 0 0 1 {:.2} {:.2} Tm ({}) Tj ET",
            font.pdf_name(),
            size,
            rgb.0,
            rgb.1,
            rgb.2,
            x,
            y_baseline,
            lit
        ));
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
        let (left_clean, _) = normalize_pdf_text(&format!(
            "Sampati Community Edition | Report ID: {short_id}"
        ));
        let left_lit = escape_pdf_literal(&left_clean);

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
            ops.push(format!(
                "BT /F1 7.5 Tf {:.3} {:.3} {:.3} rg 1 0 0 1 {:.2} 28.00 Tm ({}) Tj ET",
                SLATE_600.0, SLATE_600.1, SLATE_600.2, MARGIN_L, left_lit
            ));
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
        // For page i (0-indexed): content_id = 6 + i*2, page_id = 7 + i*2
        let mut objects: Vec<(usize, Vec<u8>)> = Vec::with_capacity(5 + page_count * 2);

        let mut kid_refs = Vec::with_capacity(page_count);
        for i in 0..page_count {
            kid_refs.push(format!("{} 0 R", 7 + i * 2));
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
            let content_id = 6 + i * 2;
            let page_id = 7 + i * 2;
            let stream_raw = ops.join("\n");
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
            encoder
                .write_all(stream_raw.as_bytes())
                .map_err(|e| format!("PDF zlib compression error: {e}"))?;
            let compressed = encoder
                .finish()
                .map_err(|e| format!("PDF zlib finalize error: {e}"))?;

            let mut content_obj = Vec::with_capacity(compressed.len() + 64);
            content_obj.extend_from_slice(
                format!(
                    "<< /Length {} /Filter /FlateDecode >>\nstream\n",
                    compressed.len()
                )
                .as_bytes(),
            );
            content_obj.extend_from_slice(&compressed);
            content_obj.extend_from_slice(b"\nendstream");
            objects.push((content_id, content_obj));

            let page_obj = format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {:.2} {:.2}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {} 0 R >>",
                PAGE_W, PAGE_H, content_id
            );
            objects.push((page_id, page_obj.into_bytes()));
        }

        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

        let mut offsets = vec![0usize; objects.len() + 1];
        for (obj_id, body) in &objects {
            offsets[*obj_id] = pdf.len();
            pdf.extend_from_slice(format!("{obj_id} 0 obj\n").as_bytes());
            pdf.extend_from_slice(body);
            pdf.extend_from_slice(b"\nendobj\n");
        }

        let xref_offset = pdf.len();
        let total_objs = objects.len() + 1;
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

    let meta_rows = [
        ("Organization", org_display, "Framework", fw_label.as_str()),
        ("Entity", entity_display, "Status Scope", status_label),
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
        let (v1_clean, _) = normalize_pdf_text(v1);
        let v1_trunc: String = v1_clean.chars().take(34).collect();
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
        let (v2_clean, _) = normalize_pdf_text(v2);
        let v2_trunc: String = v2_clean.chars().take(36).collect();
        let val_font = if k2 == "Report ID" {
            Font::Mono
        } else {
            Font::Regular
        };
        canvas.draw_text(
            MARGIN_L + half_w + 76.0,
            row_y,
            &v2_trunc,
            val_font,
            if k2 == "Report ID" { 7.0 } else { 8.0 },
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
    canvas.y = bar_y - 8.0;

    if normalized_chars > 0 {
        let notice = format!(
            "Text Normalization Notice: {normalized_chars} non-ASCII character(s) were normalized for PDF Type1 font compatibility (e.g., currency/punctuation transliterated or unsupported glyphs marked as '?'). Export CSV or JSON for original UTF-8 text."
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
            assert!(line.is_ascii());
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
        assert!(rendered.normalized_char_count > 0);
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
