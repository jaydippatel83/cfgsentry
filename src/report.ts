import type { Finding, Severity } from "./types.js";

const ANSI = { red: 31, yellow: 33, cyan: 36, gray: 90, green: 32, bold: 1 } as const;

export function formatReport(findings: Finding[], filesScanned: number, color: boolean): string {
  const paint = (c: keyof typeof ANSI, s: string) => (color ? `\x1b[${ANSI[c]}m${s}\x1b[0m` : s);
  const sevColor: Record<Severity, keyof typeof ANSI> = { high: "red", medium: "yellow", low: "cyan" };

  if (findings.length === 0) {
    return paint("green", `✔ ${filesScanned} config file${filesScanned === 1 ? "" : "s"} scanned, nothing suspicious.`);
  }

  const byFile = new Map<string, Finding[]>();
  for (const f of findings) byFile.set(f.file, [...(byFile.get(f.file) ?? []), f]);

  const out: string[] = [];
  for (const [file, list] of byFile) {
    out.push(paint("bold", file));
    for (const f of list) {
      const pos = `${f.line}:${f.column}`.padEnd(8);
      out.push(`  ${paint("gray", pos)}${paint(sevColor[f.severity], f.severity.padEnd(7))}${f.rule.padEnd(24)}${f.message}`);
      if (f.snippet) out.push(`  ${" ".repeat(8)}${paint("gray", `> ${f.snippet}`)}`);
    }
    out.push("");
  }

  const count = (s: Severity) => findings.filter((f) => f.severity === s).length;
  const parts = (["high", "medium", "low"] as const).filter((s) => count(s) > 0).map((s) => `${count(s)} ${s}`);
  out.push(
    paint(
      count("high") > 0 ? "red" : "yellow",
      `✖ ${findings.length} finding${findings.length === 1 ? "" : "s"} (${parts.join(", ")}) in ${byFile.size} of ${filesScanned} config file${filesScanned === 1 ? "" : "s"}`,
    ),
  );
  return out.join("\n");
}
