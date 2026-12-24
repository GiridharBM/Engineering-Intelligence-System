import { cp, rm } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const webRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const dist = resolve(webRoot, "dist");
const target = resolve(webRoot, "..", "src", "eis", "_resources", "dashboard");

await rm(target, { recursive: true, force: true });
await cp(dist, target, { recursive: true });
console.log(`copied dashboard assets to ${target}`);
