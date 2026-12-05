import { readFileSync, statSync } from "node:fs";
import { basename } from "node:path";
import {
  EXEC_RULES,
  FETCH_RULES,
  HIDDEN_BELOW_BLANKS,
  INVISIBLE_RE_G,
  LIFECYCLE_SCRIPTS,
  LINE_RULES,
  NON_REGISTRY_DEP_RE,
  SUSPICIOUS_SCRIPT_RE,
} from "./rules.js";
import type { FileKind, Finding, Severity } from "./types.js";

export const IGNORE_MARK = "cfgsentry-ignore";
const MAX_FILE_BYTES = 5 * 1024 * 1024;

export function fileKind(path: string): FileKind {
  return /\.[cm]?[jt]sx?$/i.test(path) ? "code" : "data";
}

/** Scan file contents. `file` is used for display and to pick which rules apply. */
export function scanSource(file: string, source: string): Finding[] {
  const text = source.charCodeAt(0) === 0xfeff ? source.slice(1) : source;
  const lines = text.split(/\r?\n/);
  const kind = fileKind(file);
  const findings: Finding[] = [];
  const add = (rule: string, severity: Severity, line: number, column: number, message: string) =>
    findings.push({ rule, severity, file, line, column, message, snippet: makeSnippet(lines[line - 1] ?? "", column) });

  // First line hit per rule, recorded even when an ignore comment hides it,
  // so an ignore comment cannot switch off the loader-pattern check.
  const rawHits = new Map<string, number>();

  lines.forEach((line, i) => {
    const ignored = line.includes(IGNORE_MARK) || (i > 0 && lines[i - 1]!.includes(IGNORE_MARK));
    for (const rule of LINE_RULES) {
      if (!rule.kinds.includes(kind)) continue;
      const m = rule.test(line);
      if (!m) continue;
      if (!rawHits.has(rule.id)) rawHits.set(rule.id, i + 1);
      if (ignored && rule.ignorable) continue;
      add(rule.id, rule.severity, i + 1, m.column, m.message);
    }
  });

  const fetchLine = firstHit(rawHits, FETCH_RULES);
  const execLine = firstHit(rawHits, EXEC_RULES);
  if (fetchLine !== undefined && execLine !== undefined) {
    add(
      "loader-pattern",
      "high",
      fetchLine,
      1,
      `Fetches remote data (line ${fetchLine}) and runs code (line ${execLine}): this is how config-file malware loaders work`,
    );
  }

  let blanks = 0;
  lines.forEach((line, i) => {
    if (line.trim() === "") {
      blanks++;
      return;
    }
    if (blanks >= HIDDEN_BELOW_BLANKS) {
      add("hidden-below", "medium", i + 1, 1, `Code after ${blanks} blank lines, pushed out of view`);
    }
    blanks = 0;
  });

  if (basename(file).toLowerCase() === "package.json") {
    for (const f of scanPackageJson(text, lines)) add(f.rule, f.severity, f.line, 1, f.message);
  }

  return findings.sort((a, b) => a.line - b.line || a.column - b.column);
}

export function scanFile(path: string, displayPath = path): Finding[] {
  if (statSync(path).size > MAX_FILE_BYTES) return [];
  return scanSource(displayPath, readFileSync(path, "utf8"));
}

function firstHit(hits: Map<string, number>, ids: Set<string>): number | undefined {
  let best: number | undefined;
  for (const id of ids) {
    const line = hits.get(id);
    if (line !== undefined && (best === undefined || line < best)) best = line;
  }
  return best;
}

interface PkgFinding {
  rule: string;
  severity: Severity;
  line: number;
  message: string;
}

function scanPackageJson(text: string, lines: string[]): PkgFinding[] {
  let pkg: Record<string, unknown>;
  try {
    pkg = JSON.parse(text);
  } catch {
    return [];
  }
  const out: PkgFinding[] = [];
  const lineOf = (key: string, value?: string) => {
    const needle = `"${key}"`;
    const idx = lines.findIndex((l) => l.includes(needle) && (value === undefined || l.includes(value.slice(0, 20))));
    return idx === -1 ? 1 : idx + 1;
  };

  const scripts = isRecord(pkg.scripts) ? pkg.scripts : {};
  for (const name of LIFECYCLE_SCRIPTS) {
    const cmd = scripts[name];
    if (typeof cmd === "string" && SUSPICIOUS_SCRIPT_RE.test(cmd)) {
      out.push({
        rule: "install-script",
        severity: "high",
        line: lineOf(name),
        message: `"${name}" runs automatically on install and downloads or evaluates code: ${truncate(cmd, 80)}`,
      });
    }
  }

  for (const field of ["dependencies", "devDependencies", "optionalDependencies"]) {
    const deps = pkg[field];
    if (!isRecord(deps)) continue;
    for (const [name, spec] of Object.entries(deps)) {
      if (typeof spec === "string" && NON_REGISTRY_DEP_RE.test(spec)) {
        out.push({
          rule: "non-registry-dependency",
          severity: "low",
          line: lineOf(name, spec),
          message: `${name} is installed from ${truncate(spec, 60)} instead of the npm registry`,
        });
      }
    }
  }
  return out;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function truncate(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

function visible(s: string): string {
  return s
    .replace(/[ \t]{9,}/g, (m) => `⟨${m.length} spaces⟩`)
    .replace(INVISIBLE_RE_G, (c) => `⟨U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}⟩`);
}

/** Excerpt around `column`, with whitespace runs and invisible characters made visible. */
export function makeSnippet(line: string, column: number): string {
  const left = visible(line.slice(0, column - 1)).trimStart();
  const right = visible(line.slice(column - 1));
  const l = left.length > 30 ? `…${left.slice(-30)}` : left;
  const r = right.length > 60 ? `${right.slice(0, 60)}…` : right;
  return (l + r).trimEnd();
}
