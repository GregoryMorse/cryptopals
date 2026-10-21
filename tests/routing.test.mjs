import assert from "node:assert/strict";
import test from "node:test";
import {studioURL} from "../manimext/studio/routing.mjs";
test("all local media and APIs stay under their plan without double-prefixing",()=>{
  const moduleURL="http://127.0.0.1:8765/studio/abc/routing.mjs";
  assert.equal(studioURL("/camera",moduleURL),"/studio/abc/camera");
  assert.equal(studioURL("/takes/camera.webm?token=private",moduleURL),"/studio/abc/takes/camera.webm?token=private");
  assert.equal(studioURL("/studio/abc/delivery/id/config",moduleURL),"/studio/abc/delivery/id/config");
  assert.equal(studioURL("/config","http://127.0.0.1:8765/routing.mjs"),"/config");
  assert.equal(studioURL("/capture.js","file:///workspace/routing.mjs"),"/capture.js");
});
