export type Severity = "high" | "medium" | "low";

export const SEVERITY_RANK: Record<Severity, number> = { low: 1, medium: 2, high: 3 };

/** "code" files are executed by Node (js/ts); "data" files are JSON/YAML/etc. */
export type FileKind = "code" | "data";

export interface Finding {
  /** Rule id, e.g. "hidden-offscreen-code". */
  rule: string;
  severity: Severity;
  /** Path as displayed to the user. */
  file: string;
  /** 1-based line number. */
  line: number;
  /** 1-based column number. */
  column: number;
  message: string;
  /** Short printable excerpt; long whitespace runs and invisible characters are made visible. */
  snippet: string;
}
