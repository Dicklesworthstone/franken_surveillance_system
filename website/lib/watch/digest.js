// SHA-256 of a fetched file, as lowercase hex. Browsers offer this only to pages
// served over HTTPS or from this machine; elsewhere the answer is null.
export async function sha256Of(blob) {
  if (!globalThis.crypto?.subtle) return null;
  const hash = await crypto.subtle.digest("SHA-256", await blob.arrayBuffer());
  return Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, "0")).join("");
}
