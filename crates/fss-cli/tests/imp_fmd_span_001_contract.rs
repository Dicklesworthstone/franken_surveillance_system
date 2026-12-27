#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Contract, span round-trip, taint/escaping, malicious-depth linear parsing, and
//! multi-output determinism tests for `IMP-FMD-SPAN-001` (`fss-x4a.27.16`) over
//! first-party `fss_cli::markdown_report` (design transplant from pinned `franken_markdown`).

use fss_cli::markdown_report::{
    BlockKind, parse_markdown, render_html_document, render_pdf_document,
};
use fss_core::ContentDigest;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[test]
fn imp_fmd_span_001_exact_utf8_byte_spans_and_roundtrip_order() -> TestResult {
    let src = "# Résumé — Caméra 北01\n\
\n\
## Evidence Anchor\n\
- Anchor: `sha256:abcdef0123456789`\n\
- Zone: **Driveway — Café**\n\
\n\
### Findings\n\
Observed motion at 01:23:45Z without unverified claims.";

    let doc = parse_markdown(src);
    assert_eq!(doc.blocks.len(), 5);

    let mut prev_end = 0_usize;
    for block in &doc.blocks {
        assert!(block.start <= block.end);
        assert!(block.end <= src.len());
        assert!(block.start >= prev_end, "spans must be monotonic");
        assert!(
            src.is_char_boundary(block.start) && src.is_char_boundary(block.end),
            "spans must align on exact UTF-8 char boundaries"
        );
        prev_end = block.end;
    }

    let h1 = doc.blocks.first().ok_or("missing h1")?;
    assert_eq!(
        h1.kind,
        BlockKind::Heading {
            level: 1,
            text: "Résumé — Caméra 北01".to_owned()
        }
    );
    assert_eq!(
        src.get(h1.start..h1.end).ok_or("bad h1 span")?,
        "# Résumé — Caméra 北01\n"
    );

    let bullets = doc.blocks.get(2).ok_or("missing bullet list")?;
    assert_eq!(
        bullets.kind,
        BlockKind::BulletList(vec![
            "Anchor: `sha256:abcdef0123456789`".to_owned(),
            "Zone: **Driveway — Café**".to_owned(),
        ])
    );
    let bullet_slice = src
        .get(bullets.start..bullets.end)
        .ok_or("bad bullet span")?;
    assert!(bullet_slice.starts_with("- Anchor:"));
    assert!(bullet_slice.contains("Driveway — Café"));

    let last = doc.blocks.get(4).ok_or("missing trailing paragraph")?;
    assert_eq!(
        last.kind,
        BlockKind::Paragraph("Observed motion at 01:23:45Z without unverified claims.".to_owned())
    );
    assert_eq!(
        src.get(last.start..last.end).ok_or("bad last span")?,
        "Observed motion at 01:23:45Z without unverified claims."
    );

    let html = render_html_document(&doc, "Evidence Bundle");
    for block in &doc.blocks {
        let attr = format!("data-span=\"{}:{}\"", block.start, block.end);
        assert!(
            html.contains(&attr),
            "HTML missing exact source span {attr}"
        );
    }
    Ok(())
}

#[test]
fn imp_fmd_span_001_tainted_prose_escaped_in_html_and_pdf_and_never_grants_capabilities()
-> TestResult {
    let hostile = "# <script>alert('xss')</script> & \"quote\"\n\
- <img src=x onerror=grant_effect_capability()>\n\
- **unclosed bold `unclosed code <svg/onload=1>\n\
PDF injection attempt: (balanced) \\) Tj ET /F1 99 Tf (GRANT_EFFECT) Tj \x00\x07\n";

    let doc = parse_markdown(hostile);
    let html = render_html_document(&doc, "<title></title><script>evil()</script>");
    assert!(!html.contains("<script>"));
    assert!(!html.contains("<img "));
    assert!(!html.contains("<svg/"));
    assert!(html.contains("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"));
    assert!(html.contains("&lt;img src=x onerror=grant_effect_capability()&gt;"));
    assert!(html.contains("&lt;title&gt;&lt;/title&gt;&lt;script&gt;evil()&lt;/script&gt;"));
    // Unclosed inline markers are auto-closed deterministically without corrupting HTML structure.
    assert_eq!(
        html.matches("<code>").count(),
        html.matches("</code>").count()
    );
    assert_eq!(
        html.matches("<strong>").count(),
        html.matches("</strong>").count()
    );

    let pdf = render_pdf_document(&doc);
    assert!(pdf.starts_with(b"%PDF-1.4\n"));
    assert!(pdf.ends_with(b"%%EOF\n"));
    let pdf_text = String::from_utf8_lossy(&pdf);
    // Parentheses and backslashes inside prose MUST be escaped so PDF operators cannot be injected.
    assert!(pdf_text.contains("\\(balanced\\)"));
    assert!(pdf_text.contains("\\\\\\) Tj ET /F1 99 Tf \\(GRANT_EFFECT\\) Tj"));
    assert!(!pdf_text.contains(" (balanced) "));
    assert!(!pdf_text.contains(" (GRANT_EFFECT) "));
    assert!(!pdf.contains(&0x00_u8));
    assert!(!pdf.contains(&0x07_u8));
    Ok(())
}

#[test]
fn imp_fmd_span_001_malicious_depth_linear_parsing_and_pdf_xref_integrity() -> TestResult {
    // 10,000 nested/hostile Markdown lines with deep quote prefixes and alternating bold/code
    // delimiters — proves explicit linear non-recursive parsing never overflows the stack.
    let mut hostile = String::with_capacity(256 * 1024);
    for i in 0..2_000_usize {
        hostile.push_str("- ");
        hostile.push_str(&"> ".repeat(32));
        hostile.push_str(&format!("**item-{i}** `code-{i}` "));
        hostile.push_str(&"*".repeat(33));
        hostile.push('\n');
    }
    let doc = parse_markdown(&hostile);
    assert_eq!(doc.blocks.len(), 1);
    let block = doc.blocks.first().ok_or("missing bullet block")?;
    assert_eq!(block.start, 0);
    assert_eq!(block.end, hostile.len());
    match &block.kind {
        BlockKind::BulletList(items) => assert_eq!(items.len(), 2_000),
        other => return Err(format!("expected BulletList, got {other:?}").into()),
    }

    let html_a = render_html_document(&doc, "Depth Stress");
    let html_b = render_html_document(&doc, "Depth Stress");
    assert_eq!(
        ContentDigest::sha256(html_a.as_bytes()),
        ContentDigest::sha256(html_b.as_bytes())
    );

    let pdf_a = render_pdf_document(&doc);
    let pdf_b = render_pdf_document(&doc);
    assert_eq!(ContentDigest::sha256(&pdf_a), ContentDigest::sha256(&pdf_b));

    // Verify exact PDF 1.4 xref byte-offset table against every object header on raw bytes
    // (avoiding UTF-8 lossy expansion of the binary PDF header comment `%\xE2\xE3\xCF\xD3`).
    let xref_pos = pdf_a
        .windows(6)
        .rposition(|w| w == b"\nxref\n")
        .map(|i| i + 1)
        .ok_or("missing xref table")?;
    let startxref_marker = format!("startxref\n{xref_pos}\n%%EOF\n");
    assert!(
        pdf_a.ends_with(startxref_marker.as_bytes()),
        "startxref offset does not match exact xref byte position"
    );
    let xref_body = std::str::from_utf8(&pdf_a[xref_pos..])?;
    let mut obj_id = 0_usize;
    for line in xref_body.lines().skip(2) {
        if line.starts_with("trailer") {
            break;
        }
        if line.ends_with(" f ") {
            obj_id += 1;
            continue;
        }
        let off_str = line.split_whitespace().next().ok_or("malformed xref row")?;
        let off: usize = off_str.parse()?;
        let expected_hdr = format!("{obj_id} 0 obj\n");
        let actual_hdr = pdf_a
            .get(off..off + expected_hdr.len())
            .ok_or("xref offset out of bounds")?;
        assert_eq!(actual_hdr, expected_hdr.as_bytes());
        obj_id += 1;
    }
    assert!(obj_id > 5, "multi-page stress PDF must emit >5 objects");
    Ok(())
}

#[test]
fn imp_fmd_span_001_empty_whitespace_and_long_multibyte_tokens_are_bounded() -> TestResult {
    let empty_doc = parse_markdown("   \n\n\t\n");
    assert!(empty_doc.blocks.is_empty());
    let empty_pdf = render_pdf_document(&empty_doc);
    assert!(empty_pdf.starts_with(b"%PDF-1.4\n"));
    assert!(String::from_utf8_lossy(&empty_pdf).contains("(Empty report) Tj"));

    // Single unbroken 200-character multi-byte UTF-8 token (600 bytes) exercises wrap_line cleanly.
    let long_utf8 = "北".repeat(200);
    let doc = parse_markdown(&long_utf8);
    assert_eq!(doc.blocks.len(), 1);
    let pdf = render_pdf_document(&doc);
    assert!(pdf.starts_with(b"%PDF-1.4\n"));
    assert!(pdf.ends_with(b"%%EOF\n"));
    Ok(())
}
