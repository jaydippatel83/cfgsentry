# cfgsentry

**Your dependencies get scanned. Your config files don't.**

Malware has started hiding in the files every JavaScript project runs without anyone reading them: `next.config.ts`, `postcss.config.mjs`, `eslint.config.js`, `tailwind.config.js`. A typical injection adds a few hundred spaces after `export default nextConfig;` and puts an obfuscated loader after them, off the right edge of the editor. The loader fetches a payload (often through a blockchain RPC endpoint, so there is no server to take down) and starts it as a hidden `node` process every time you run `next dev`.

`cfgsentry` finds that. It has **zero runtime dependencies**.

```console
$ npx cfgsentry

next.config.ts
  2:327   high   hidden-offscreen-code   Code hidden after a run of 300 spaces/tabs, off-screen in most editors
          > …efault nextConfig;⟨300 spaces⟩global["r"]=require;fetch("https://bsc-dataseed.binance.org"…
  2:1     high   loader-pattern          Fetches remote data (line 2) and runs code (line 2): this is how config-file malware loaders work
  ...

✖ 9 findings (8 high, 1 medium) in 2 of 14 config files
```

## Usage

```sh
npx cfgsentry                 # scan config files under the current folder
npx cfgsentry apps/web        # scan a specific folder or file
npx cfgsentry --staged        # scan only staged config files (pre-commit)
npx cfgsentry --json          # machine-readable output
npx cfgsentry --list          # show which files would be scanned
npx cfgsentry --fail-on medium
```

The exit code is `1` when a finding meets `--fail-on` (default `high`) and `2` on a usage error.

### Pre-commit hook

[husky](https://typicode.github.io/husky/): `.husky/pre-commit`

```sh
npx cfgsentry --staged
```

[lefthook](https://github.com/evilmartians/lefthook): `lefthook.yml`

```yaml
pre-commit:
  commands:
    cfgsentry:
      run: npx cfgsentry --staged
```

`--staged` reads files from the git index, so it scans exactly what is about to be committed.

### CI (GitHub Actions)

```yaml
- run: npx cfgsentry
```

## What it scans

Anything that looks like tooling config, in every folder except `node_modules`, `.git`, and build output:

- `*.config.{js,cjs,mjs,ts,cts,mts}` and `*-config.*` (Next, Vite, Tailwind, PostCSS, ESLint, Gatsby, Jest, Playwright...)
- `.eslintrc*`, `.babelrc*`, `.prettierrc*`, `.stylelintrc*`, `.postcssrc*`, `.swcrc`, `.mocharc*`, `.lintstagedrc*`
- `gatsby-node`, `gatsby-browser`, `gatsby-ssr`
- `package.json`

A file you name on the command line is always scanned.

## Rules

| Rule | Severity | Catches |
| --- | --- | --- |
| `hidden-offscreen-code` | high | Code after a long run of spaces/tabs, or after very deep indentation |
| `hidden-below` | medium | Code after 25+ blank lines |
| `invisible-unicode` | high | Zero-width and bidi-override characters (Trojan Source) |
| `code-after-export` | high | Anything after `export default x;` on the same line |
| `loader-pattern` | high | Network access **and** code execution in the same file |
| `dynamic-code` | high | `eval`, `new Function`, `vm.*`, `data:` imports |
| `process-spawn` | high | `child_process`, `spawn`, `execSync`, `process.binding` |
| `detached-process` | high | `detached: true`, `windowsHide`, `.unref()`, `stdio: 'ignore'` |
| `blockchain-rpc` | high | `eth_call`, JSON-RPC bodies, known RPC hosts |
| `global-tamper` | high | `global['x'] = ...`, aliasing `require` |
| `obfuscated-identifiers` | high | `_0x1a2b`-style names |
| `escaped-strings` | high | Long `\x..` / `\u....` runs |
| `network-call` | medium | `fetch`, `http(s)`/`net`/`tls` modules, WebSocket |
| `encoded-blob` | medium | 200+ characters of base64/hex |
| `decode-call` | medium | `atob`, `Buffer.from(..., 'base64')`, `String.fromCharCode` |
| `long-line` | medium | Lines over 1000 characters |
| `install-script` | high | `preinstall`/`postinstall`/`prepare` scripts that download or evaluate code |
| `non-registry-dependency` | low | Dependencies installed from git or URLs |

## False positives

Put `cfgsentry-ignore` in a comment on the line, or on the line above:

```js
// cfgsentry-ignore: we really do fetch the schema at build time
const schema = await fetch(SCHEMA_URL).then((r) => r.json());
```

Rules that detect **hiding** (`hidden-offscreen-code`, `hidden-below`, `invisible-unicode`, `code-after-export`) and `loader-pattern` can't be silenced this way. An attacker who can hide code can add an ignore comment too.

## API

```ts
import { scanSource, scanFile, findConfigFiles } from "cfgsentry";

const findings = scanSource("next.config.ts", source);
```

## If it finds something

1. **Don't run** `dev`, `build`, or `install` in that project again until it's clean.
2. Use `git log -p -- <file>` to find the commit that added the code, and note which machine it came from.
3. Remove the code, then check that machine. This malware re-injects itself into config files while the machine is still infected.
4. Rotate any secrets that were in `.env` or the shell environment on that machine.

## License

MIT
