import { cbcMac, equalBytes } from "./cbc-mac.mjs";

const expected = Uint8Array.from([
  0x29, 0x6b, 0x8d, 0x7c, 0xb7, 0x8a, 0x24, 0x3d,
  0xda, 0x4d, 0x0a, 0x61, 0xd3, 0x3b, 0xbd, 0xd1
]);
const status = document.querySelector("#status");

try {
  const response = await fetch(new URL("./forged.js", import.meta.url), { cache: "no-store" });
  if (!response.ok) throw new Error("HTTP " + response.status);
  const source = new Uint8Array(await response.arrayBuffer());
  const tag = await cbcMac(source, new TextEncoder().encode("YELLOW SUBMARINE"));
  if (!equalBytes(tag, expected)) throw new Error("CBC-MAC mismatch; script not inserted");
  status.textContent = "CBC-MAC matched. Running the forged program.";
  const script = document.createElement("script");
  script.textContent = new TextDecoder("utf-8").decode(source);
  document.body.appendChild(script);
} catch (error) {
  status.textContent = String(error);
}
