// Stage and camera are both 16:9, so their normalized width and height match.
const clamp = (n, low, high) => Math.min(high, Math.max(low, n));
export function moveLayer(layer, dx, dy) {
  return {...layer, x: clamp(layer.x + dx, 0, 1 - layer.width), y: clamp(layer.y + dy, 0, 1 - layer.width)};
}
export function resizeLayer(layer, corner, dx, dy, aspect = 16 / 9) {
  const sx = corner.includes("e") ? 1 : -1, sy = corner.includes("s") ? 1 : -1;
  const anchorX = layer.x + (sx < 0 ? layer.width : 0);
  const anchorY = layer.y + (sy < 0 ? layer.width : 0);
  const maximum = Math.min(sx > 0 ? 1 - anchorX : anchorX, sy > 0 ? 1 - anchorY : anchorY);
  const delta = (sx * dx * aspect * aspect + sy * dy) / (aspect * aspect + 1);
  const width = clamp(layer.width + delta, .08, maximum);
  return {...layer, width, x: anchorX - (sx < 0 ? width : 0), y: anchorY - (sy < 0 ? width : 0)};
}
