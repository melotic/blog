// CI budget + integrity gate. Fails the build when the site gets heavier or old URLs break.
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { extname, join } from 'node:path';

const DIST = 'dist';
const MAX_HTML_GZ = 12 * 1024; // per page
const MAX_CSS_GZ = 16 * 1024; // all stylesheets combined
const MAX_JS_FILES = 0; // zero client-side JS

const walk = (dir) =>
  readdirSync(dir, { withFileTypes: true }).flatMap((entry) =>
    entry.isDirectory() ? walk(join(dir, entry.name)) : [join(dir, entry.name)],
  );

const failures = [];
const gz = (file) => gzipSync(readFileSync(file)).length;

if (!existsSync(DIST)) {
  console.error('dist/ not found. Run `npm run build` first.');
  process.exit(1);
}

const files = walk(DIST);

const jsFiles = files.filter((f) => ['.js', '.mjs'].includes(extname(f)));
if (jsFiles.length > MAX_JS_FILES) {
  failures.push(
    `client JS is ${jsFiles.length} file(s), budget is ${MAX_JS_FILES}: ${jsFiles.join(', ')}`,
  );
}

let htmlCount = 0;
let worstHtml = { file: '', size: 0 };
for (const file of files.filter((f) => extname(f) === '.html')) {
  htmlCount++;
  const size = gz(file);
  if (size > worstHtml.size) worstHtml = { file, size };
  if (size > MAX_HTML_GZ) failures.push(`${file} is ${size}B gzipped (budget ${MAX_HTML_GZ}B)`);
}

const cssFiles = files.filter((f) => extname(f) === '.css');
const cssGz = cssFiles.reduce((sum, f) => sum + gz(f), 0);
if (cssGz > MAX_CSS_GZ) failures.push(`CSS is ${cssGz}B gzipped total (budget ${MAX_CSS_GZ}B)`);

const required = [
  'index.html',
  'archives/index.html',
  'tags/index.html',
  'tags/security/index.html',
  'search/index.html',
  'search-index.json',
  'og.png',
  '404.html',
  'rss.xml',
  'sitemap-index.xml',
  'staticwebapp.config.json',
  'posts/bcw2-fileless/index.html',
  'posts/dont-be-a-gold-fish/index.html',
  '2020/03/breaking-secure-online-tests-hacking-respondus-lockdown-browser-pt-1/index.html',
];
for (const file of required) {
  if (!existsSync(join(DIST, file))) failures.push(`missing required output: ${file}`);
}

const searchIndex = join(DIST, 'search-index.json');
if (existsSync(searchIndex) && gz(searchIndex) > 25 * 1024) {
  failures.push(`search-index.json is ${gz(searchIndex)}B gzipped (budget ${25 * 1024}B)`);
}

// Old Hugo/WordPress routes that no longer have a page must keep redirecting.
const config = JSON.parse(readFileSync(join(DIST, 'staticwebapp.config.json'), 'utf8'));
const routes = config.routes ?? [];
for (const old of ['/posts', '/categories', '/index.xml']) {
  const match = routes.find(
    (r) => r.route === old && (r.statusCode === 301 || r.statusCode === 302),
  );
  if (!match) failures.push(`no 30x redirect for old route ${old}`);
}
// Real pages must not be shadowed by redirects.
for (const live of ['/tags', '/tags/', '/search', '/search/']) {
  if (routes.some((r) => r.route === live)) failures.push(`redirect shadows live page: ${live}`);
}
// No draft posts in the built output.
if (files.some((f) => f.includes('ntlm-relay-attacks')))
  failures.push('draft post leaked into dist/');

console.log(`html pages: ${htmlCount}, largest gz: ${worstHtml.file} (${worstHtml.size}B)`);
console.log(`css gz total: ${cssGz}B in ${cssFiles.length} file(s)`);
console.log(`js files: ${jsFiles.length}`);

if (failures.length) {
  console.error('\nBudget/integrity check failed:');
  for (const failure of failures) {
    if (process.env.GITHUB_ACTIONS) {
      console.log(
        `::error title=Budget check::${failure.replaceAll('%', '%25').replaceAll('\n', '%0A')}`,
      );
    }
    console.error(` - ${failure}`);
  }
  process.exit(1);
}
console.log('Budget/integrity check passed.');
