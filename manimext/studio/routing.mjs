// Keep every take, stream and publishing window bound to its video plan.
export function studioURL(path, moduleURL = import.meta.url) {
  const base = /^https?:/.test(moduleURL) ? new URL(".", moduleURL).pathname : "/";
  if (base !== "/" && path.startsWith(base)) return path;
  return base + path.replace(/^\//, "");
}
