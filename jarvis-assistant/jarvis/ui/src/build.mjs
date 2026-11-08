// Rebuilds ../static/jarvis-ui.js. Only needed when editing core.js:
//   npm install three@0.187.0 esbuild@0.25.12 && node build.mjs
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import path from "node:path";

// Resolve esbuild/three from the folder you ran npm install in (the current directory).
const require = createRequire(path.join(process.cwd(), "package.json"));
const { build } = require("esbuild");

const here = path.dirname(fileURLToPath(import.meta.url));
await build({
  entryPoints: [path.join(here, "core.js")],
  outfile: path.join(here, "..", "static", "jarvis-ui.js"),
  bundle: true, minify: true, format: "esm", target: "es2020", legalComments: "eof",
  nodePaths: [path.join(process.cwd(), "node_modules")],
});
console.log("built static/jarvis-ui.js");
