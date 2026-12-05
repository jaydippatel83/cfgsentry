import type { FileKind, Severity } from "./types.js";

export interface LineMatch {
  /** 1-based column of the suspicious code. */
  column: number;
  message: string;
}

export interface LineRule {
  id: string;
  severity: Severity;
  /**
   * Whether an inline `cfgsentry-ignore` comment may silence this rule.
   * Rules that detect *hiding* are never ignorable: an attacker who can hide
   * code can also add an ignore comment.
   */
  ignorable: boolean;
  kinds: readonly FileKind[];
  test(line: string): LineMatch | null;
}

const CODE: readonly FileKind[] = ["code"];
const ALL: readonly FileKind[] = ["code", "data"];

/** Zero-width, bidi-override and other invisible characters (Trojan Source and friends). */
export const INVISIBLE_RE = /[­​-‏‪-‮⁠-⁤⁦-⁩﻿]/;
export const INVISIBLE_RE_G = new RegExp(INVISIBLE_RE.source, "g");

function patternRule(
  id: string,
  severity: Severity,
  message: string,
  patterns: RegExp[],
  opts: { kinds?: readonly FileKind[]; ignorable?: boolean } = {},
): LineRule {
  return {
    id,
    severity,
    ignorable: opts.ignorable ?? true,
    kinds: opts.kinds ?? CODE,
    test(line) {
      for (const re of patterns) {
        const m = re.exec(line);
        if (m) return { column: m.index + 1, message };
      }
      return null;
    },
  };
}

const MIN_INLINE_GAP = 60;
const MIN_LEADING_GAP = 120;

export const hiddenOffscreenCode: LineRule = {
  id: "hidden-offscreen-code",
  severity: "high",
  ignorable: false,
  kinds: ALL,
  test(line) {
    const lead = /^[ \t]*/.exec(line)![0].length;
    if (lead >= MIN_LEADING_GAP && lead < line.length) {
      return {
        column: lead + 1,
        message: `Code starts after ${lead} characters of indentation, off-screen in most editors`,
      };
    }
    const m = new RegExp(`\\S([ \\t]{${MIN_INLINE_GAP},})(?=\\S)`).exec(line);
    if (m) {
      const gap = m[1]!.length;
      return {
        column: m.index + 1 + gap + 1,
        message: `Code hidden after a run of ${gap} spaces/tabs, off-screen in most editors`,
      };
    }
    return null;
  },
};

export const invisibleUnicode: LineRule = {
  id: "invisible-unicode",
  severity: "high",
  ignorable: false,
  kinds: ALL,
  test(line) {
    const m = INVISIBLE_RE.exec(line);
    if (!m) return null;
    const cp = m[0].codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0");
    return { column: m.index + 1, message: `Invisible character U+${cp} can hide or reorder code` };
  },
};

export const codeAfterExport: LineRule = {
  id: "code-after-export",
  severity: "high",
  ignorable: false,
  kinds: CODE,
  test(line) {
    const m = /^\s*(?:export\s+default|module\.exports\s*=)\s*[\w$.]+\s*;\s*(?=\S)/.exec(line);
    if (!m || line.slice(m[0].length).startsWith("//")) return null;
    return {
      column: m[0].length + 1,
      message: "Code on the same line after the config export, a common injection spot",
    };
  },
};

export const longLine: LineRule = {
  id: "long-line",
  severity: "medium",
  ignorable: true,
  kinds: CODE,
  test(line) {
    return line.length > 1000
      ? { column: 1001, message: `Line is ${line.length} characters long; config files rarely need this` }
      : null;
  },
};

export const dynamicCode = patternRule(
  "dynamic-code",
  "high",
  "Runs code built from a string at load time",
  [
    /(?<![\w$.])eval\s*\(/,
    /\bnew\s+Function\s*\(/,
    /(?<![\w$.])Function\s*\(\s*['"`]/,
    /\bvm\s*\.\s*(?:runInThisContext|runInNewContext|runInContext|compileFunction|Script)\b/,
    /['"`](?:node:)?vm['"`]/,
    /\bimport\s*\(\s*['"`]data:/,
  ],
);

export const processSpawn = patternRule(
  "process-spawn",
  "high",
  "Starts other processes from a config file",
  [
    /['"`](?:node:)?child_process['"`]/,
    /(?<![\w$])(?:execSync|spawnSync|execFileSync|execFile|spawn|fork)\s*\(/,
    /\bprocess\s*\.\s*(?:binding|dlopen|mainModule)\b/,
  ],
);

export const detachedProcess = patternRule(
  "detached-process",
  "high",
  "Starts a hidden or detached background process",
  [
    /\bdetached\s*:\s*(?:true\b|!0)/,
    /\bwindowsHide\s*:\s*(?:true\b|!0)/,
    /\.unref\s*\(\s*\)/,
    /\bstdio\s*:\s*['"`]ignore['"`]/,
  ],
);

export const networkCall = patternRule(
  "network-call",
  "medium",
  "Makes network requests while the config loads",
  [
    /(?<![\w$.])fetch\s*\(/,
    /\b(?:https?|net|tls|dgram)\s*\.\s*(?:request|get|connect|createConnection|createSocket)\s*\(/,
    /\brequire\s*\(\s*['"`](?:node:)?(?:https?|net|tls|dgram|axios)['"`]\s*\)/,
    /\bfrom\s+['"`](?:node:)?(?:https?|net|tls|dgram|axios)['"`]/,
    /\bimport\s*\(\s*['"`](?:node:)?(?:https?|net|tls|dgram|axios)['"`]/,
    /\bXMLHttpRequest\b/,
    /\bnew\s+WebSocket\s*\(/,
  ],
);

export const blockchainRpc = patternRule(
  "blockchain-rpc",
  "high",
  "Talks to a blockchain RPC endpoint; malware uses these to fetch its payload",
  [
    /\beth_(?:call|getTransactionByHash|getTransactionReceipt|getStorageAt|getCode|getLogs|blockNumber)\b/,
    /['"`]?jsonrpc['"`]?\s*:\s*['"`]2\.0['"`]/,
    /\b[\w.-]*(?:infura\.io|alchemy\.com|alchemyapi\.io|bsc-dataseed[\w.-]*|binance\.org|trongrid\.io|quiknode\.pro|ankr\.com|publicnode\.com|llamarpc\.com|blastapi\.io|drpc\.org|chainstack\.com|aptoslabs\.com|solana\.com|etherscan\.io|bscscan\.com|tronscan\.org)\b/i,
  ],
);

export const obfuscatedIdentifiers = patternRule(
  "obfuscated-identifiers",
  "high",
  "Obfuscator-style identifiers (_0x...)",
  [/\b_0x[0-9a-f]{4,}\b/i],
);

export const globalTamper = patternRule(
  "global-tamper",
  "high",
  "Stashes values or `require` on the global object, a known loader trick",
  [
    /\bglobal(?:This)?\s*\[\s*['"`][^'"`]{1,6}['"`]\s*\]\s*=/,
    /(?<![=!<>])=\s*require\s*(?=[;,)]|$)/,
  ],
);

export const escapeSequences: LineRule = {
  id: "escaped-strings",
  severity: "high",
  ignorable: true,
  kinds: CODE,
  test(line) {
    const hex = /(?:\\x[0-9a-f]{2}){8,}/i.exec(line);
    if (hex) return { column: hex.index + 1, message: "Long run of \\x escapes hides readable text" };
    const uni = /(?:\\u[0-9a-f]{4}){8,}/i.exec(line);
    if (uni) return { column: uni.index + 1, message: "Long run of \\u escapes hides readable text" };
    return null;
  },
};

export const encodedBlob = patternRule(
  "encoded-blob",
  "medium",
  "Long base64/hex blob; may be an encoded payload",
  [/[A-Za-z0-9+/]{200,}={0,2}/],
);

export const decodeCall = patternRule(
  "decode-call",
  "medium",
  "Decodes hidden text at runtime",
  [
    /(?<![\w$.])atob\s*\(/,
    /\bBuffer\s*\.\s*from\s*\([^)]*['"`](?:base64|hex)['"`]/,
    /\bString\s*\.\s*fromCharCode\b/,
  ],
);

export const LINE_RULES: readonly LineRule[] = [
  hiddenOffscreenCode,
  invisibleUnicode,
  codeAfterExport,
  dynamicCode,
  processSpawn,
  detachedProcess,
  blockchainRpc,
  networkCall,
  obfuscatedIdentifiers,
  globalTamper,
  escapeSequences,
  encodedBlob,
  decodeCall,
  longLine,
];

/** Rules whose hits feed the file-level "loader-pattern" check. */
export const FETCH_RULES = new Set(["network-call", "blockchain-rpc"]);
export const EXEC_RULES = new Set(["dynamic-code", "process-spawn"]);

/** Blank lines in a row before code that count as "pushed out of view". */
export const HIDDEN_BELOW_BLANKS = 25;

export const LIFECYCLE_SCRIPTS = [
  "preinstall",
  "install",
  "postinstall",
  "preuninstall",
  "uninstall",
  "postuninstall",
  "prepare",
  "preprepare",
  "postprepare",
  "prepublish",
] as const;

export const SUSPICIOUS_SCRIPT_RE =
  /\b(?:curl|wget|Invoke-WebRequest|iwr|irm|Invoke-Expression|iex|powershell|pwsh)\b|\bnode\s+(?:-e|--eval|-p|--print)\b|\b(?:bash|sh|zsh)\s+-c\b|\|\s*(?:ba|z)?sh\b|base64|https?:\/\//i;

export const NON_REGISTRY_DEP_RE = /^(?:https?:|git(?:\+[\w-]+)?:|github:|gitlab:|bitbucket:|[\w-]+\/[\w.-]+(?:#.*)?$)/;
