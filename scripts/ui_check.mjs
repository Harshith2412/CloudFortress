// Real-browser UI check: logs in, visits every page, records console/page errors, captures screenshots.
// Usage: node scripts/ui_check.mjs <baseUrl> <user> <password> <outDir>
import { createRequire } from "module";
import fs from "fs";
const require = createRequire(import.meta.url);
const puppeteer = require(process.env.PUPPETEER_PATH || "puppeteer");
const [base, user, pw, out] = process.argv.slice(2);
fs.mkdirSync(out, { recursive: true });
const exe = process.env.CHROME_PATH;
const browser = await puppeteer.launch({ headless: true, executablePath: exe, args: ["--no-sandbox"] });
const page = await browser.newPage();
await page.setViewport({ width: 1366, height: 900 });
const errors = [];
page.on("pageerror", e => errors.push("pageerror: " + e.message));
page.on("console", m => { if (m.type() === "error") errors.push("console: " + m.text()); });
const results = [];
await page.goto(base + "/ui/", { waitUntil: "networkidle0" });
await page.type("#u", user); await page.type("#p", pw);
await Promise.all([page.click("#login button"), page.waitForSelector("#nav a", { timeout: 15000 })]);
const badge = await page.$eval("#badge", e => e.textContent);
const pages = ["overview","assets","identities","controls","findings","network","events","incidents","plans","jobs","exceptions","integrations","evidence","audit","reports"];
for (const p of pages) {
  await page.goto(`${base}/ui/#/${p}`, { waitUntil: "networkidle0" });
  await page.waitForFunction(() => !document.querySelector("#view").textContent.includes("Loading…"), { timeout: 15000 });
  const text = await page.$eval("#view", e => e.innerText);
  const failed = /^Error:/m.test(text);
  const rows = await page.$$eval("#view tbody tr", r => r.length);
  results.push({ page: p, ok: !failed, table_rows: rows, heading: text.split("\n")[0] });
  if (["overview","findings","controls","plans","jobs","network","audit","integrations"].includes(p)) await page.screenshot({ path: `${out}/ui-${p}.png`, fullPage: false });
}
// keyboard: first Tab from body reaches skip link
await page.goto(`${base}/ui/#/overview`, { waitUntil: "networkidle0" });
await page.keyboard.press("Tab");
const focused = await page.evaluate(() => document.activeElement?.textContent || "");
await browser.close();
const summary = { base, user, badge, pages: results, keyboard_first_focus: focused, errors, ok: results.every(r => r.ok) && errors.length === 0 };
fs.writeFileSync(`${out}/ui_check.json`, JSON.stringify(summary, null, 2));
console.log(JSON.stringify({ ok: summary.ok, pages: results.length, errors: errors.length, badge }));
process.exit(summary.ok ? 0 : 1);
