import { execFileSync, type ExecFileSyncOptionsWithStringEncoding } from "node:child_process";
import { readdirSync } from "node:fs";
import { basename, join } from "node:path";

const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  ".next",
  ".nuxt",
  ".svelte-kit",
  ".output",
  ".turbo",
  ".vercel",
  ".cache",
  ".parcel-cache",
  "dist",
  "build",
  "out",
  "coverage",
]);

const CONFIG_PATTERNS = [
  // next.config.ts, vite.config.mjs, tailwind.config.js, eslint.config.mjs, gatsby-config.js ...
  /(?:^|[.-])config\.[cm]?[jt]sx?$/i,
  // .eslintrc.cjs, .babelrc, .prettierrc.json, .postcssrc.yml ...
  /^\.(?:eslintrc|babelrc|prettierrc|stylelintrc|lintstagedrc|mocharc|swcrc|postcssrc)(?:\.[cm]?js|\.json|\.ya?ml)?$/i,
  /^gatsby-(?:node|browser|ssr)\.[cm]?[jt]sx?$/i,
  /^package\.json$/i,
];

export function isConfigFile(path: string): boolean {
  const name = basename(path);
  return CONFIG_PATTERNS.some((re) => re.test(name));
}

/** Recursively find config files under `root`, skipping dependency and build folders. */
export function findConfigFiles(root: string): string[] {
  const out: string[] = [];
  const walk = (dir: string) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (e.isSymbolicLink()) continue;
      const full = join(dir, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) walk(full);
      } else if (e.isFile() && isConfigFile(e.name)) {
        out.push(full);
      }
    }
  };
  walk(root);
  return out.sort();
}

export interface StagedFile {
  path: string;
  content: string;
}

/** Staged config files, read from the git index: exactly what is about to be committed. */
export function stagedConfigFiles(cwd = process.cwd()): StagedFile[] {
  // Pipe stderr so git's own errors don't leak to the terminal; callers report failures.
  const opts: ExecFileSyncOptionsWithStringEncoding = {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    maxBuffer: 16 * 1024 * 1024,
  };
  const names = execFileSync("git", ["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"], opts)
    .split("\0")
    .filter((p) => p && isConfigFile(p));
  return names.map((path) => ({ path, content: execFileSync("git", ["show", `:${path}`], opts) }));
}
