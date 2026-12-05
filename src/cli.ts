#!/usr/bin/env node
import { statSync } from "node:fs";
import { createRequire } from "node:module";
import { relative } from "node:path";
import { findConfigFiles, stagedConfigFiles } from "./files.js";
import { formatReport } from "./report.js";
import { scanFile, scanSource } from "./scan.js";
import { SEVERITY_RANK, type Finding, type Severity } from "./types.js";

const VERSION: string = createRequire(import.meta.url)("../package.json").version;

const HELP = `cfgsentry ${VERSION}
Scan config files for hidden malware payloads.

Usage
  cfgsentry [paths...]      Scan config files under paths (default: .)
  cfgsentry --staged        Scan staged config files (use in a pre-commit hook)

Options
  --fail-on <level>   Exit 1 when a finding is at least this severe:
                      high (default), medium, low, none
  --json              Print findings as JSON
  --list              Only list the files that would be scanned
  -h, --help          Show this help
  -v, --version       Show version

Silence a false positive with a "cfgsentry-ignore" comment on the line
or the line above. Rules that detect hidden code cannot be silenced.`;

interface Args {
  paths: string[];
  staged: boolean;
  json: boolean;
  list: boolean;
  failOn: Severity | "none";
}

function parseArgs(argv: string[]): Args {
  const args: Args = { paths: [], staged: false, json: false, list: false, failOn: "high" };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "-h" || a === "--help") exit(HELP, 0);
    else if (a === "-v" || a === "--version") exit(VERSION, 0);
    else if (a === "--staged") args.staged = true;
    else if (a === "--json") args.json = true;
    else if (a === "--list") args.list = true;
    else if (a === "--fail-on" || a.startsWith("--fail-on=")) {
      const v = a.includes("=") ? a.split("=")[1] : argv[++i];
      if (v !== "high" && v !== "medium" && v !== "low" && v !== "none") {
        exit(`cfgsentry: --fail-on must be high, medium, low or none`, 2);
      }
      args.failOn = v;
    } else if (a.startsWith("-")) exit(`cfgsentry: unknown option ${a}\n\n${HELP}`, 2);
    else args.paths.push(a);
  }
  return args;
}

function exit(msg: string, code: number): never {
  (code === 0 ? process.stdout : process.stderr).write(`${msg}\n`);
  process.exit(code);
}

const display = (p: string) => (relative(process.cwd(), p) || p).replace(/\\/g, "/");

function main() {
  const args = parseArgs(process.argv.slice(2));
  const findings: Finding[] = [];
  let files: string[];

  if (args.staged) {
    let staged;
    try {
      staged = stagedConfigFiles();
    } catch {
      exit(`cfgsentry: --staged needs git and must run inside a git repository`, 2);
    }
    files = staged.map((f) => f.path);
    if (!args.list) for (const f of staged) findings.push(...scanSource(f.path, f.content));
  } else {
    files = [];
    for (const p of args.paths.length ? args.paths : ["."]) {
      let isDir: boolean;
      try {
        isDir = statSync(p).isDirectory();
      } catch {
        exit(`cfgsentry: cannot read ${p}`, 2);
      }
      // An explicitly named file is scanned even if its name doesn't look like a config.
      files.push(...(isDir ? findConfigFiles(p) : [p]));
    }
    if (!args.list) for (const f of files) findings.push(...scanFile(f, display(f)));
  }

  if (args.list) {
    for (const f of files) console.log(display(f));
    return;
  }

  if (args.json) {
    console.log(JSON.stringify({ version: VERSION, filesScanned: files.length, findings }, null, 2));
  } else {
    const color = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
    console.log(formatReport(findings, files.length, color));
  }

  if (args.failOn !== "none") {
    const threshold = SEVERITY_RANK[args.failOn];
    if (findings.some((f) => SEVERITY_RANK[f.severity] >= threshold)) process.exitCode = 1;
  }
}

main();
