// Renders Mermaid sources to SVG for tools/docs/diagrams.py (authoring time only; the docs build never runs this).
//
// Run by diagrams.py as:
//   npx -y -p @mermaid-js/mermaid-cli@<pinned> node tools/docs/render_mermaid.mjs <jobs.json>
// jobs.json: {"config": {...mermaid config...}, "fontCss": "<file of @font-face rules>",
//             "jobs": [{"id": "d-name", "input": "<file>", "output": "<file>"}]}
//
// It uses mermaid-cli's own renderMermaid (not the mmdc command) for one reason: customFontCSS, which loads the
// family's Geist into the page before Mermaid measures the labels, so the boxes are sized for the font the SVG
// embeds. The CLI has no flag for it.
import { readFileSync, writeFileSync, realpathSync, existsSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { pathToFileURL } from "node:url";

function findPackage() {
  // npx -p puts the package's bin on PATH; follow mmdc back to the package root.
  for (const dir of (process.env.PATH || "").split(path.delimiter)) {
    const bin = path.join(dir, "mmdc");
    if (!existsSync(bin)) continue;
    let d = path.dirname(realpathSync(bin));
    while (d !== path.dirname(d)) {
      const pj = path.join(d, "package.json");
      if (existsSync(pj) && JSON.parse(readFileSync(pj, "utf8")).name === "@mermaid-js/mermaid-cli") return d;
      d = path.dirname(d);
    }
  }
  throw new Error("mmdc not found on PATH: run this through `npx -p @mermaid-js/mermaid-cli@<version>`");
}

const spec = JSON.parse(readFileSync(process.argv[2], "utf8"));
const pkg = findPackage();
const require = createRequire(path.join(pkg, "package.json"));
const { renderMermaid } = await import(pathToFileURL(path.join(pkg, "src", "index.js")).href);
const puppeteer = (await import(pathToFileURL(require.resolve("puppeteer")).href)).default;

const browser = await puppeteer.launch({ headless: true });
try {
  for (const job of spec.jobs) {
    const { data } = await renderMermaid(browser, readFileSync(job.input, "utf8"), "svg", {
      backgroundColor: "transparent",
      mermaidConfig: spec.config,
      customFontCSS: [{ cssUrl: pathToFileURL(spec.fontCss) }],
      fontEmbed: false, // diagrams.py embeds the fonts itself, in the palette block
      svgId: job.id,
    });
    writeFileSync(job.output, data);
    console.log("rendered " + job.id);
  }
} finally {
  await browser.close();
}
