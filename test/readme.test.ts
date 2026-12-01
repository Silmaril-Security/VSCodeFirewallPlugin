import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

test("the README links the standalone archive of the package's own release", async () => {
  const { version } = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
  const readme = await readFile(new URL("../README.md", import.meta.url), "utf8");
  assert.ok(
    readme.includes(`[v${version} standalone archive](https://github.com/Silmaril-Security/VSCodeFirewallPlugin/releases/tag/v${version})`),
    `README must link the v${version} standalone archive`,
  );
});
