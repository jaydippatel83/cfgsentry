import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

// Each test spawns node (and sometimes git); that can be slow on Windows.
vi.setConfig({ testTimeout: 30_000 });

const ROOT = resolve(import.meta.dirname, "..");
// Built into .test-dist/ (a sibling of dist/) so the CLI's "../package.json" lookup still works.
const CLI = join(ROOT, ".test-dist", "cli.js");

// Inert stand-in for an injected loader: never executed, only scanned.
const INFECTED = `export default {};${" ".repeat(300)}global['r']=require;fetch('https://bsc-dataseed.binance.org')\n`;
const CLEAN = `export default { reactStrictMode: true };\n`;
// Only a medium finding (network-call), to exercise --fail-on thresholds.
const MEDIUM_ONLY = `const s = await fetch("https://example.com/schema.json");\nexport default {};\n`;

let tmp: string;

function fixture(name: string, files: Record<string, string>): string {
  const dir = join(tmp, name);
  for (const [file, content] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, file)), { recursive: true });
    writeFileSync(join(dir, file), content);
  }
  return dir;
}

function run(args: string[], cwd: string) {
  const r = spawnSync(process.execPath, [CLI, ...args], {
    cwd,
    encoding: "utf8",
    // Keep git from finding a repository above the temp folder.
    env: { ...process.env, NO_COLOR: "1", GIT_CEILING_DIRECTORIES: tmp },
  });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
}

beforeAll(() => {
  const tsup = join(ROOT, "node_modules", "tsup", "dist", "cli-default.js");
  execFileSync(process.execPath, [tsup, "--out-dir", ".test-dist"], { cwd: ROOT, stdio: "ignore" });
  tmp = mkdtempSync(join(tmpdir(), "cfgsentry-cli-"));
}, 60_000);

afterAll(() => {
  rmSync(tmp, { recursive: true, force: true });
});

describe("exit codes", () => {
  it("exits 0 and says so when nothing is found", () => {
    const dir = fixture("clean", { "next.config.js": CLEAN });
    const r = run([], dir);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("1 config file scanned, nothing suspicious");
  });

  it("exits 1 on a high finding", () => {
    const dir = fixture("infected", { "next.config.js": INFECTED });
    const r = run([], dir);
    expect(r.code).toBe(1);
    expect(r.stdout).toContain("hidden-offscreen-code");
  });

  it("exits 2 on an unknown option", () => {
    const r = run(["--nope"], tmp);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("unknown option --nope");
  });

  it("exits 2 on a path that doesn't exist", () => {
    const r = run(["missing-dir"], tmp);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("cannot read missing-dir");
  });
});

describe("--fail-on", () => {
  let dir: string;
  beforeAll(() => {
    dir = fixture("medium", { "vite.config.mjs": MEDIUM_ONLY });
  });

  it("ignores medium findings by default", () => {
    expect(run([], dir).code).toBe(0);
  });

  it.each([
    [["--fail-on", "medium"], 1],
    [["--fail-on=medium"], 1],
    [["--fail-on", "low"], 1],
    [["--fail-on", "high"], 0],
  ])("%j exits %i", (args, code) => {
    expect(run(args, dir).code).toBe(code);
  });

  it("never fails with none, even on high findings", () => {
    const infected = fixture("infected-none", { "next.config.js": INFECTED });
    expect(run(["--fail-on", "none"], infected).code).toBe(0);
  });

  it.each([[["--fail-on", "critical"]], [["--fail-on"]], [["--fail-on="]]])("rejects %j", (args) => {
    const r = run(args, dir);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("--fail-on must be");
  });
});

describe("output modes", () => {
  it("--json prints parseable findings", () => {
    const dir = fixture("json", { "next.config.js": INFECTED, "package.json": "{}" });
    const r = run(["--json"], dir);
    expect(r.code).toBe(1);
    const out = JSON.parse(r.stdout);
    expect(out.filesScanned).toBe(2);
    expect(out.findings.length).toBeGreaterThan(0);
    expect(out.findings[0]).toMatchObject({ file: "next.config.js", severity: "high" });
  });

  it("--list prints the files it would scan and scans nothing", () => {
    const dir = fixture("list", {
      "next.config.js": INFECTED,
      "apps/web/tailwind.config.ts": CLEAN,
      "src/index.ts": CLEAN,
      "node_modules/pkg/next.config.js": CLEAN,
    });
    const r = run(["--list"], dir);
    expect(r.code).toBe(0);
    expect(r.stdout.trim().split(/\r?\n/)).toEqual(["apps/web/tailwind.config.ts", "next.config.js"]);
  });

  it("scans an explicitly named file even if it isn't a config file", () => {
    const dir = fixture("named", { "src/loader.js": INFECTED });
    expect(run(["src/loader.js"], dir).code).toBe(1);
  });

  it("--version prints the package version", () => {
    const r = run(["--version"], tmp);
    expect(r.code).toBe(0);
    expect(r.stdout.trim()).toMatch(/^\d+\.\d+\.\d+/);
  });
});

describe("--staged", () => {
  const git = (cwd: string, ...args: string[]) => execFileSync("git", args, { cwd, stdio: "ignore" });

  it("scans the staged version of config files, not the working copy", () => {
    const dir = fixture("repo", { "next.config.js": INFECTED, "other.config.js": CLEAN });
    git(dir, "init", "-q");
    git(dir, "add", "next.config.js");
    // The working copy is clean again, but the index still holds the infected version.
    writeFileSync(join(dir, "next.config.js"), CLEAN);

    const r = run(["--staged"], dir);
    expect(r.code).toBe(1);
    expect(r.stdout).toContain("next.config.js");
    expect(run(["--staged", "--list"], dir).stdout.trim()).toBe("next.config.js");
  });

  it("passes when nothing is staged", () => {
    const dir = fixture("empty-repo", { "next.config.js": INFECTED });
    git(dir, "init", "-q");
    expect(run(["--staged"], dir).code).toBe(0);
  });

  it("exits 2 with a clear message outside a git repository", () => {
    const dir = fixture("no-repo", { "next.config.js": CLEAN });
    const r = run(["--staged"], dir);
    expect(r.code).toBe(2);
    expect(r.stderr.trim()).toBe("cfgsentry: --staged needs git and must run inside a git repository");
  });
});
