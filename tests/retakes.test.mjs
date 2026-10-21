import assert from "node:assert/strict";
import test from "node:test";
import {RetakeCleanup} from "../manimext/studio/retakes.mjs";

test("cleanup snapshots references, serializes requests and rotates upload generation", async () => {
  const requests = [], camera = {clips:[{file:"shared.webm"}, {file:"shared.webm"}, {}]};
  let id = 0, release;
  const cleanup = new RetakeCleanup({automatic_cleanup:true, token:"private"}, camera, () => {}, {
    uuid:() => String(++id), request:async (url, options) => {
      requests.push(JSON.parse(options.body));
      if (requests.length === 1) await new Promise(resolve => {release = resolve;});
      return {ok:true, json:async () => ({files:1})};
    }
  });
  const first = cleanup.sync("retake", {supersedes:"old"});
  cleanup.rotate(); camera.clips = [{file:"new.webm"}];
  const second = cleanup.sync("retain", {settled:true});
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(requests.length, 1); release(); await Promise.all([first, second]);
  assert.deepEqual(requests[0].clips, ["shared.webm"]);
  assert.deepEqual(requests[1].clips, ["new.webm"]);
  assert.equal(requests[0].generation, "2"); assert.equal(requests[1].generation, "3");
  assert.equal(camera.recordingGeneration, "3");
  assert.equal(requests[0].supersedes, "old"); assert.equal(requests[1].settled, true);
});

test("cleanup failures preserve capture and a subsequent request retries", async () => {
  let attempts = 0; const reports = [];
  const cleanup = new RetakeCleanup({automatic_cleanup:true, token:"private"}, {clips:[]},
    message => reports.push(message), {uuid:() => "uuid", request:async () => {
      if (++attempts === 1) throw new Error("temporary outage");
      return {ok:true, json:async () => ({files:3})};
    }});
  assert.equal(await cleanup.sync("fresh"), null);
  assert.equal((await cleanup.sync()).files, 3);
  assert.ok(reports[0].includes("will retry"));
});

test("older server configurations do not attempt unsupported cleanup endpoints", async () => {
  const camera = {clips:[]};
  const cleanup = new RetakeCleanup({}, camera, () => {}, {
    uuid:() => "uuid", request:() => {throw new Error("unexpected request");}
  });
  cleanup.rotate(); assert.equal(await cleanup.sync("fresh"), null);
  assert.equal(camera.recordingId, undefined);
});


test("default browser fetch is called without borrowing the cleanup object as its receiver", async () => {
  const original = globalThis.fetch;
  let called = false;
  globalThis.fetch = async function () {
    assert.equal(this, undefined); called = true;
    return {ok:true, json:async () => ({files:0})};
  };
  try {
    const cleanup = new RetakeCleanup({automatic_cleanup:true}, {clips:[]}, () => {}, {uuid:() => "uuid"});
    await cleanup.sync("fresh");
    assert.equal(called, true);
  } finally {globalThis.fetch = original;}
});
