// Copies the xterm.js browser bundles into frontend/vendor (no bundler needed).
const fs = require('fs');
const path = require('path');
const root = path.join(__dirname, '..');
const out = path.join(root, 'frontend', 'vendor');
fs.mkdirSync(out, { recursive: true });
const files = {
  'xterm.js': '@xterm/xterm/lib/xterm.js',
  'xterm.css': '@xterm/xterm/css/xterm.css',
  'addon-fit.js': '@xterm/addon-fit/lib/addon-fit.js',
  'addon-search.js': '@xterm/addon-search/lib/addon-search.js',
  'addon-web-links.js': '@xterm/addon-web-links/lib/addon-web-links.js',
  'addon-unicode11.js': '@xterm/addon-unicode11/lib/addon-unicode11.js',
};
for (const [name, rel] of Object.entries(files)) {
  fs.copyFileSync(path.join(root, 'node_modules', rel), path.join(out, name));
}
console.log('vendored', Object.keys(files).length, 'files to frontend/vendor');
