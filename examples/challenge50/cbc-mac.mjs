// WebCrypto adds one PKCS#7 block to the explicitly padded source.
// The preceding ciphertext block is the challenge's CBC-MAC.
export async function cbcMac(source, keyBytes) {
  if (!(source instanceof Uint8Array) || !(keyBytes instanceof Uint8Array)) {
    throw new TypeError("Expected raw byte arrays");
  }
  if (keyBytes.length !== 16) throw new RangeError("AES-128 key required");
  const pad = 16 - (source.length % 16);
  const padded = new Uint8Array(source.length + pad);
  padded.set(source);
  padded.fill(pad, source.length);
  const key = await crypto.subtle.importKey(
    "raw", keyBytes, { name: "AES-CBC" }, false, ["encrypt"]
  );
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-CBC", iv: new Uint8Array(16) }, key, padded
  ));
  return ciphertext.slice(padded.length - 16, padded.length);
}

export function equalBytes(left, right) {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index++) difference |= left[index] ^ right[index];
  return difference === 0;
}
