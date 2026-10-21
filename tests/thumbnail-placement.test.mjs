import assert from "node:assert/strict";
import {test} from "node:test";
import {moveLayer, resizeLayer} from "../manimext/studio/placement.mjs";
const layer = {x: .4, y: .4, width: .3, mirror: true};
test("dragging stays within the image", () => {
  assert.deepEqual(moveLayer(layer, -2, 2), {...layer, x: 0, y: .7});
});
test("all four resize handles keep the opposite corner fixed", () => {
  for (const corner of ["nw", "ne", "sw", "se"]) {
    const sx = corner.includes("e") ? 1 : -1, sy = corner.includes("s") ? 1 : -1;
    const resized = resizeLayer(layer, corner, sx * .1, sy * .1);
    assert.ok(Math.abs(resized.width - .4) < 1e-10);
    const anchor = value => [value.x + (sx < 0 ? value.width : 0), value.y + (sy < 0 ? value.width : 0)];
    assert.deepEqual(anchor(resized), anchor(layer));
  }
});
test("resizing clamps to minimum size and frame boundaries", () => {
  assert.equal(resizeLayer(layer, "se", -10, -10).width, .08);
  const huge = resizeLayer(layer, "se", 10, 10);
  assert.ok(huge.x + huge.width <= 1 && huge.y + huge.width <= 1);
});
