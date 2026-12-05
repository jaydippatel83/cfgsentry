import { defineConfig } from "tsup";

export default defineConfig({
  entry: { index: "src/index.ts", cli: "src/cli.ts" },
  format: ["esm"],
  target: "node18",
  // Type declarations come from `tsc -p tsconfig.build.json` (TypeScript 7 has no API for tsup's dts bundler).
  dts: false,
  clean: true,
  sourcemap: false,
});
