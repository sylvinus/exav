//! PDFs whose structure is nested deep, for the tests of the walk here and of
//! the page text in exav-render.

/// A PDF of `objects`.
fn pdf_with(objects: &str) -> Vec<u8> {
    format!("%PDF-1.7\n{objects}trailer\n<</Root 1 0 R /Size 3>>\n%%EOF\n").into_bytes()
}

/// PDFs whose structure is `2 * levels` deep, by name.
pub fn deep_pdfs(levels: usize) -> Vec<(&'static str, Vec<u8>)> {
    let n = levels * 2;
    let arrays = format!("{}{}", "[".repeat(n), "]".repeat(n));
    let dicts = format!("{}{}", "<</A ".repeat(n), ">>".repeat(n));
    let names = "/A ".repeat(n);
    let strings = format!("{}x{}", "(".repeat(n), ")".repeat(n));
    let mixed = format!("{}{}", "[<</A ".repeat(n), ">>]".repeat(n));
    // A chain of pages, each the parent of the next: 20,000 objects.
    let mut tree = String::from("1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n");
    for i in 2..20_000 {
        tree.push_str(&format!(
            "{i} 0 obj\n<</Type/Pages/Kids[{} 0 R]/Count 1/Parent {} 0 R>>\nendobj\n",
            i + 1,
            i - 1
        ));
    }
    // Objects that refer to each other.
    let cycle = "1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n\
        2 0 obj\n<</Type/Pages/Kids[2 0 R 3 0 R]/Count 1/Parent 3 0 R>>\nendobj\n\
        3 0 obj\n<</Type/Pages/Kids[2 0 R]/Count 1/Parent 2 0 R>>\nendobj\n";
    // A content stream's own nesting.
    let content = format!("q {}BT (x) Tj ET {}", "q ".repeat(n), "Q ".repeat(n));
    let stream = format!(
        "1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n\
         2 0 obj\n<</Type/Pages/Kids[3 0 R]/Count 1>>\nendobj\n\
         3 0 obj\n<</Type/Page/Parent 2 0 R/Contents 4 0 R>>\nendobj\n\
         4 0 obj\n<</Length {}>>\nstream\n{content}\nendstream\nendobj\n",
        content.len()
    );
    let tj = format!(
        "1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n\
         2 0 obj\n<</Type/Pages/Kids[3 0 R]/Count 1>>\nendobj\n\
         3 0 obj\n<</Type/Page/Parent 2 0 R/Contents 4 0 R>>\nendobj\n\
         4 0 obj\n<</Length {}>>\nstream\nBT {}(x){} TJ ET\nendstream\nendobj\n",
        n * 2 + 14,
        "[".repeat(n),
        "]".repeat(n)
    );
    let obj = |body: &str| format!("1 0 obj\n{body}\nendobj\n");
    vec![
        ("arrays", pdf_with(&obj(&arrays))),
        ("dictionaries", pdf_with(&obj(&dicts))),
        ("names", pdf_with(&obj(&format!("[{names}]")))),
        ("strings", pdf_with(&obj(&strings))),
        ("arrays of dictionaries", pdf_with(&obj(&mixed))),
        ("page tree", pdf_with(&tree)),
        ("page cycle", pdf_with(cycle)),
        ("q/Q", pdf_with(&stream)),
        ("TJ arrays", pdf_with(&tj)),
    ]
}
