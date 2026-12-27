#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Single-parsed-AST deterministic Markdown -> self-contained HTML5 + PDF 1.4 renderer
//! implementing `IMP-FMD-PUBLISH-001` / `IMP-FMD-SPAN-001` (`RC-11`).
//!
//! Semantic plane: `"support"` (pure deterministic projection of forensic report Markdown into
//! offline HTML5 and PDF 1.4 documents; zero network, zero unsafe, zero external crates).

use std::fmt::Write as _;

/// One parsed Markdown block with exact UTF-8 byte source span (`IMP-FMD-SPAN-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpannedBlock {
    /// Start byte offset in original Markdown source.
    pub start: usize,
    /// End byte offset in original Markdown source.
    pub end: usize,
    /// Block kind and content.
    pub kind: BlockKind,
}

/// Supported deterministic forensic report block kinds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BlockKind {
    /// ATX heading (`#` .. `###`) with level `1..=3`.
    Heading {
        /// Heading depth `1..=3`.
        level: u8,
        /// Plain heading text.
        text: String,
    },
    /// Unordered bullet list items.
    BulletList(Vec<String>),
    /// Plain paragraph text.
    Paragraph(String),
}

/// One parsed Markdown document AST shared identically between HTML5 and PDF emitters.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MarkdownDocument {
    /// Ordered spanned blocks.
    pub blocks: Vec<SpannedBlock>,
}

/// Parses bounded Markdown source linearly (zero recursion, explicit span preservation).
#[must_use]
pub fn parse_markdown(src: &str) -> MarkdownDocument {
    let mut blocks = Vec::new();
    let mut pending_bullets: Vec<String> = Vec::new();
    let mut bullets_start: usize = 0;
    let mut offset = 0_usize;

    let flush_bullets =
        |blocks: &mut Vec<SpannedBlock>, pending: &mut Vec<String>, start: usize, end: usize| {
            if !pending.is_empty() {
                let items = std::mem::take(pending);
                blocks.push(SpannedBlock {
                    start,
                    end,
                    kind: BlockKind::BulletList(items),
                });
            }
        };

    for raw_line in src.split_inclusive('\n') {
        let line_end = offset + raw_line.len();
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            flush_bullets(&mut blocks, &mut pending_bullets, bullets_start, offset);
        } else if let Some(rest) = trimmed.strip_prefix("### ") {
            flush_bullets(&mut blocks, &mut pending_bullets, bullets_start, offset);
            blocks.push(SpannedBlock {
                start: offset,
                end: line_end,
                kind: BlockKind::Heading {
                    level: 3,
                    text: rest.trim().to_owned(),
                },
            });
        } else if let Some(rest) = trimmed.strip_prefix("## ") {
            flush_bullets(&mut blocks, &mut pending_bullets, bullets_start, offset);
            blocks.push(SpannedBlock {
                start: offset,
                end: line_end,
                kind: BlockKind::Heading {
                    level: 2,
                    text: rest.trim().to_owned(),
                },
            });
        } else if let Some(rest) = trimmed.strip_prefix("# ") {
            flush_bullets(&mut blocks, &mut pending_bullets, bullets_start, offset);
            blocks.push(SpannedBlock {
                start: offset,
                end: line_end,
                kind: BlockKind::Heading {
                    level: 1,
                    text: rest.trim().to_owned(),
                },
            });
        } else if let Some(rest) = trimmed.strip_prefix("- ") {
            if pending_bullets.is_empty() {
                bullets_start = offset;
            }
            pending_bullets.push(rest.trim().to_owned());
        } else {
            flush_bullets(&mut blocks, &mut pending_bullets, bullets_start, offset);
            blocks.push(SpannedBlock {
                start: offset,
                end: line_end,
                kind: BlockKind::Paragraph(trimmed.to_owned()),
            });
        }
        offset = line_end;
    }
    flush_bullets(&mut blocks, &mut pending_bullets, bullets_start, offset);
    MarkdownDocument { blocks }
}

fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn render_inline_html(text: &str) -> String {
    // Deterministic linear inline formatting for **bold** and `code` spans with full HTML escaping.
    let mut out = String::with_capacity(text.len() + 16);
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    let mut in_bold = false;
    let mut in_code = false;
    while i < chars.len() {
        if !in_code && i + 1 < chars.len() && chars[i] == '*' && chars[i + 1] == '*' {
            out.push_str(if in_bold { "</strong>" } else { "<strong>" });
            in_bold = !in_bold;
            i += 2;
        } else if chars[i] == '`' {
            out.push_str(if in_code { "</code>" } else { "<code>" });
            in_code = !in_code;
            i += 1;
        } else {
            match chars[i] {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&#39;"),
                c => out.push(c),
            }
            i += 1;
        }
    }
    if in_code {
        out.push_str("</code>");
    }
    if in_bold {
        out.push_str("</strong>");
    }
    out
}

fn strip_markdown_markers(text: &str) -> String {
    text.replace("**", "").replace('`', "")
}

/// Renders one parsed [`MarkdownDocument`] into a complete self-contained offline HTML5 string.
#[must_use]
pub fn render_html_document(doc: &MarkdownDocument, title: &str) -> String {
    let mut html = String::with_capacity(4096);
    let _ = writeln!(html, "<!DOCTYPE html>");
    let _ = writeln!(html, "<html lang=\"en\">");
    let _ = writeln!(html, "<head>");
    let _ = writeln!(html, "<meta charset=\"utf-8\">");
    let _ = writeln!(
        html,
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    );
    let _ = writeln!(html, "<title>{}</title>", escape_html(title));
    let _ = writeln!(
        html,
        "<style>body{{font-family:system-ui,-apple-system,sans-serif;max-width:52rem;margin:2rem auto;padding:0 1.25rem;line-height:1.55;color:#111827;background:#ffffff;}}h1,h2,h3{{color:#0f172a;}}code{{font-family:ui-monospace,monospace;background:#f1f5f9;padding:0.1rem 0.3rem;border-radius:3px;font-size:0.9em;}}ul{{padding-left:1.5rem;}}li{{margin:0.25rem 0;}}</style>"
    );
    let _ = writeln!(html, "</head>");
    let _ = writeln!(html, "<body><main>");
    for block in &doc.blocks {
        match &block.kind {
            BlockKind::Heading { level, text } => {
                let tag = match level {
                    1 => "h1",
                    2 => "h2",
                    _ => "h3",
                };
                let _ = writeln!(
                    html,
                    "<{tag} data-span=\"{}:{}\">{}</{tag}>",
                    block.start,
                    block.end,
                    render_inline_html(text)
                );
            }
            BlockKind::BulletList(items) => {
                let _ = writeln!(html, "<ul data-span=\"{}:{}\">", block.start, block.end);
                for item in items {
                    let _ = writeln!(html, "<li>{}</li>", render_inline_html(item));
                }
                let _ = writeln!(html, "</ul>");
            }
            BlockKind::Paragraph(text) => {
                let _ = writeln!(
                    html,
                    "<p data-span=\"{}:{}\">{}</p>",
                    block.start,
                    block.end,
                    render_inline_html(text)
                );
            }
        }
    }
    let _ = writeln!(html, "</main></body>\n</html>");
    html
}

fn pdf_escape_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let ascii = if ch.is_ascii() && !ch.is_ascii_control() {
            ch
        } else {
            '?'
        };
        match ascii {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            c => out.push(c),
        }
    }
    out
}

fn wrap_line(text: &str, max_cols: usize) -> Vec<String> {
    let max_cols = max_cols.max(1);
    if text.len() <= max_cols {
        return vec![text.to_owned()];
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if !current.is_empty() && current.len() + 1 + word.len() > max_cols {
            lines.push(std::mem::take(&mut current));
        }
        if word.len() > max_cols {
            let mut rem = word;
            while rem.len() > max_cols {
                let split = rem
                    .char_indices()
                    .nth(max_cols)
                    .map_or(rem.len(), |(idx, _)| idx);
                if !current.is_empty() {
                    lines.push(std::mem::take(&mut current));
                }
                lines.push(rem[..split].to_owned());
                rem = &rem[split..];
            }
            if !rem.is_empty() {
                current.push_str(rem);
            }
        } else {
            if !current.is_empty() {
                current.push(' ');
            }
            current.push_str(word);
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

/// Renders one parsed [`MarkdownDocument`] into a deterministic, valid, selectable-text PDF 1.4
/// document (`%PDF-1.4` + Type1 Helvetica + exact `xref` offset table + `%%EOF`).
#[must_use]
pub fn render_pdf_document(doc: &MarkdownDocument) -> Vec<u8> {
    // Lay out wrapped lines with font size across Letter pages (612 x 792 pt).
    let mut laid_out: Vec<(u8, String)> = Vec::new();
    for block in &doc.blocks {
        match &block.kind {
            BlockKind::Heading { level, text } => {
                let size = match level {
                    1 => 15_u8,
                    2 => 12_u8,
                    _ => 11_u8,
                };
                let plain = strip_markdown_markers(text);
                for line in wrap_line(&plain, 76) {
                    laid_out.push((size, line));
                }
                laid_out.push((9, String::new()));
            }
            BlockKind::BulletList(items) => {
                for item in items {
                    let plain = format!("* {}", strip_markdown_markers(item));
                    for line in wrap_line(&plain, 86) {
                        laid_out.push((9, line));
                    }
                }
                laid_out.push((9, String::new()));
            }
            BlockKind::Paragraph(text) => {
                let plain = strip_markdown_markers(text);
                for line in wrap_line(&plain, 88) {
                    laid_out.push((10, line));
                }
                laid_out.push((9, String::new()));
            }
        }
    }
    if laid_out.is_empty() {
        laid_out.push((10, "Empty report".to_owned()));
    }

    // Paginate cleanly (at most 48 lines per page).
    let mut pages_streams: Vec<String> = Vec::new();
    for chunk in laid_out.chunks(48) {
        let mut stream = String::from("BT\n");
        let mut y = 748_i32;
        for (font_size, text) in chunk {
            if !text.is_empty() {
                let escaped = pdf_escape_ascii(text);
                let _ = writeln!(
                    stream,
                    "/F1 {font_size} Tf 1 0 0 1 48 {y} Tm ({escaped}) Tj"
                );
            }
            y -= i32::from(*font_size) + 4;
        }
        stream.push_str("ET\n");
        pages_streams.push(stream);
    }

    // Object layout:
    // 1: Catalog, 2: Pages, 3: Font (/Helvetica),
    // For each page i in 0..N: (4 + 2*i) = Page object, (5 + 2*i) = Content stream object.
    let page_count = pages_streams.len();
    let total_objects = 3 + page_count * 2;
    let mut pdf = Vec::with_capacity(4096);
    pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

    let mut offsets: Vec<usize> = vec![0; total_objects + 1];

    let push_obj = |pdf: &mut Vec<u8>, offsets: &mut [usize], id: usize, body: &[u8]| {
        offsets[id] = pdf.len();
        pdf.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    };

    push_obj(
        &mut pdf,
        &mut offsets,
        1,
        b"<< /Type /Catalog /Pages 2 0 R >>",
    );

    let kids: String = (0..page_count)
        .map(|i| format!("{} 0 R", 4 + i * 2))
        .collect::<Vec<_>>()
        .join(" ");
    push_obj(
        &mut pdf,
        &mut offsets,
        2,
        format!("<< /Type /Pages /Kids [ {kids} ] /Count {page_count} >>").as_bytes(),
    );

    push_obj(
        &mut pdf,
        &mut offsets,
        3,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    );

    for (i, stream) in pages_streams.iter().enumerate() {
        let page_id = 4 + i * 2;
        let content_id = 5 + i * 2;
        push_obj(
            &mut pdf,
            &mut offsets,
            page_id,
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
            )
            .as_bytes(),
        );
        let content_obj = format!(
            "<< /Length {} >>\nstream\n{}endstream",
            stream.len(),
            stream
        );
        push_obj(&mut pdf, &mut offsets, content_id, content_obj.as_bytes());
    }

    let xref_offset = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n", total_objects + 1).as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for offset in offsets.iter().skip(1) {
        pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            total_objects + 1
        )
        .as_bytes(),
    );
    pdf
}
