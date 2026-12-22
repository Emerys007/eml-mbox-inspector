import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const root = process.cwd();
const dist = path.join(root, "dist");
fs.rmSync(dist, { recursive: true, force: true });

execFileSync("./node_modules/.bin/tsc", ["-p", "tsconfig.esm.json"], { stdio: "inherit" });
execFileSync("./node_modules/.bin/tsc", ["-p", "tsconfig.cjs.json"], { stdio: "inherit" });

const cjsDir = path.join(dist, "cjs");
for (const entry of fs.readdirSync(cjsDir)) {
  if (!entry.endsWith(".js")) continue;
  const oldPath = path.join(cjsDir, entry);
  const newPath = path.join(cjsDir, entry.replace(/\.js$/, ".cjs"));
  let content = fs.readFileSync(oldPath, "utf8");
  content = content.replace(/require\("(\.\/[^"]+?)"\)/g, (_m, rel) => {
    return rel.endsWith(".cjs") ? `require("${rel}")` : `require("${rel}.cjs")`;
  });
  fs.writeFileSync(newPath, content, "utf8");
  fs.unlinkSync(oldPath);
}

console.log("Built ESM, CJS, and type declarations cleanly.");
