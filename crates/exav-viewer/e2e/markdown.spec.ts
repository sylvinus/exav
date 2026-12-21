// The Markdown view looks the same whatever CSS reset the host's page loads:
// what it relies on from the browser's own stylesheet (list markers, weights,
// side margins, box sizing) is set by the view itself. Each reset is loaded
// into the page before the file opens, and every check is the same.
import { expect, test, type Page } from "@playwright/test";

import { failOnViolations } from "./csp.js";

failOnViolations();

const SOURCE = `# Title

Text with **strong**, *em* and ~~del~~.

## Lists

- one
  - two
    - three

1. first
2. second
   - inner

| a | b | c |
|:--|--:|---|
| 1 | 2 | 3 |

> quote
>
> > nested

\`\`\`
code
\`\`\`
`;

/** The resets a host may load: none; the two lines of the 0.0.3 report; lists with their markers inside; Tailwind's preflight, as far as it touches a document; and the classic one that sets font: inherit. */
const RESETS: Record<string, string> = {
  none: "",
  report: `ol, ul { list-style: none; } h1, h2, h3, p, pre, blockquote { margin: 0; }`,
  inside: `ol, ul { list-style: none inside; }`,
  preflight: `
    *, ::before, ::after { box-sizing: border-box; border-width: 0; border-style: solid; border-color: #e5e7eb; }
    h1, h2, h3, h4, h5, h6 { font-size: inherit; font-weight: inherit; }
    b, strong { font-weight: bolder; }
    code, kbd, samp, pre { font-family: ui-monospace, monospace; font-size: 1em; }
    table { text-indent: 0; border-color: inherit; border-collapse: collapse; }
    blockquote, dl, dd, h1, h2, h3, h4, h5, h6, hr, figure, p, pre { margin: 0; }
    hr { height: 0; color: inherit; border-top-width: 1px; }
    ol, ul, menu { list-style: none; margin: 0; padding: 0; }
  `,
  meyer: `
    h1, h2, h3, h4, h5, h6, p, blockquote, pre, del, em, strong, ol, ul, li, table, tbody, thead, tr, th, td, code {
      margin: 0; padding: 0; border: 0; font-size: 100%; font: inherit; vertical-align: baseline;
    }
    ol, ul { list-style: none; }
    blockquote { quotes: none; }
    table { border-collapse: collapse; border-spacing: 0; }
  `,
};

/** What the view's elements look like now, as the browser computes it. */
async function look(page: Page) {
  return page.evaluate(() => {
    const root = document.querySelector<HTMLElement>(".demo-frame .exav-viewer-text-markdown")!;
    const one = (selector: string) => {
      const found = root.querySelector<HTMLElement>(selector);
      if (!found) throw new Error(`no ${selector}`);
      return found;
    };
    const style = (selector: string) => getComputedStyle(one(selector));
    const box = (selector: string) => one(selector).getBoundingClientRect();
    return {
      bullets: [style(":scope > ul").listStyleType, style(":scope > ul ul").listStyleType, style(":scope > ul ul ul").listStyleType],
      numbers: style(":scope > ol").listStyleType,
      bulletInNumbers: style(":scope > ol ul").listStyleType,
      position: style(":scope > ul").listStylePosition,
      headings: [style("h1").fontWeight, style("h2").fontWeight],
      strong: style("strong").fontWeight,
      em: style("em").fontStyle,
      headers: [...root.querySelectorAll("th")].map((th) => [getComputedStyle(th).fontWeight, getComputedStyle(th).textAlign]),
      cells: [style("th").verticalAlign, style("td").verticalAlign],
      nestedQuote: [style("blockquote blockquote").marginLeft, style("blockquote blockquote").marginRight],
      // The text column: the paragraph, the headings and the code block share its edges.
      column: {
        p: [box("p").left, box("p").right],
        h1: [box("h1").left, box("h1").right],
        h2: [box("h2").left, box("h2").right],
        pre: [box("pre").left, box("pre").right],
        table: box("table").left,
        quote: box(":scope > blockquote").left,
      },
    };
  });
}

for (const [name, css] of Object.entries(RESETS)) {
  test(`the Markdown view keeps its look under ${name === "none" ? "no reset" : `the ${name} reset`}`, async ({ page }) => {
    await page.goto("./?lang=en&mode=page");
    if (css) await page.addStyleTag({ content: css });
    await page.getByTestId("file-input").setInputFiles({ name: "notes.md", mimeType: "text/markdown", buffer: Buffer.from(SOURCE) });
    await expect(page.locator(".demo-frame .exav-viewer-body")).toHaveAttribute("data-phase", "ready");
    await expect(page.locator(".demo-frame .exav-viewer-text-markdown h1")).toHaveCount(1);
    // A viewport wide enough for the column to be narrower than the view.
    const seen = await look(page);

    // Each check on its own, so that a run says everything that is wrong at once.
    // Lists: bullets, hollow in a list, square in a list in a list; numbers; a bullet list in a numbered one is hollow.
    expect.soft(seen.bullets[0], "a bullet list").toBe("disc");
    expect.soft(seen.bullets[1], "a bullet list in a list").toBe("circle");
    expect.soft(seen.bullets[2], "a bullet list in a list in a list").toBe("square");
    expect.soft(seen.numbers, "a numbered list").toBe("decimal");
    expect.soft(seen.bulletInNumbers, "a bullet list in a numbered one").toBe("circle");
    expect.soft(seen.position, "the markers are outside").toBe("outside");

    // Weights and styles.
    expect.soft(seen.headings, "headings are bold").toEqual(["700", "700"]);
    expect.soft(Number(seen.strong), "strong is bold").toBeGreaterThanOrEqual(700);
    expect.soft(seen.em, "em is italic").toBe("italic");
    expect.soft(seen.headers.map((h) => h[0]), "headers are bold").toEqual(["700", "700", "700"]);
    expect.soft(seen.headers.map((h) => h[1]), "headers follow their column's alignment, centred by default").toEqual(["left", "right", "center"]);
    expect.soft(seen.cells, "cells are in the middle").toEqual(["middle", "middle"]);
    expect.soft(seen.nestedQuote, "a quote in a quote").toEqual(["40px", "40px"]);

    // One text column: headings, paragraphs, code and quotes start at the same x, and the headings' rules end where the code block does.
    const { p, h1, h2, pre, table, quote } = seen.column;
    expect.soft(p[0], "the column is centred").toBeGreaterThan(200);
    expect.soft(h1[0], "h1 starts with the column").toBeCloseTo(p[0]!, 0);
    expect.soft(h2[0], "h2 starts with the column").toBeCloseTo(p[0]!, 0);
    expect.soft(pre[0], "code starts with the column").toBeCloseTo(p[0]!, 0);
    expect.soft(table, "a table starts with the column").toBeCloseTo(p[0]!, 0);
    expect.soft(quote, "a quote starts with the column").toBeCloseTo(p[0]!, 0);
    expect.soft(h1[1], "h1 ends with the column").toBeCloseTo(p[1]!, 0);
    expect.soft(h2[1], "h2 ends with the column").toBeCloseTo(p[1]!, 0);
    expect.soft(pre[1], "code ends with the column").toBeCloseTo(p[1]!, 0);
  });
}
