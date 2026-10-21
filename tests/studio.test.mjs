import assert from "node:assert/strict";
import {eraseClips} from "../manimext/studio/camera.mjs";
import {pacing} from "../manimext/studio/pacing.mjs";
const original = {file: "camera.webm", media_start: 10, media_end: 40, source_in: 2};
assert.deepEqual(eraseClips([original], 20, 30), [
  {...original, media_end: 20},
  {...original, media_start: 30, source_in: 22}
]);
assert.deepEqual(eraseClips([original], 5, 50), []);
assert.deepEqual(eraseClips([original], 0, 5), [original]);
assert.deepEqual(original, {file: "camera.webm", media_start: 10, media_end: 40, source_in: 2});
const cue = {start: 10, duration: 20};
assert.deepEqual(pacing(15, cue, 10), {percent: .25, read: 2, partial: .5});
assert.equal(pacing(5, cue, 10).percent, 0);
assert.equal(pacing(35, cue, 10).read, 10);
console.log("Studio: camera retake trimming, source offsets and estimated word pacing passed.");

import vm from "node:vm";
import fs from "node:fs";
let Processor;
const messages = [];
const worklet = {
  AudioWorkletProcessor: class {constructor() {this.port = {postMessage: message => messages.push(message)};}},
  registerProcessor: (_, cls) => {Processor = cls;},
  Float32Array, currentFrame: 0
};
vm.runInNewContext(fs.readFileSync(new URL("../manimext/studio/capture.js", import.meta.url), "utf8"), worklet);
const recorder = new Processor();
recorder.port.onmessage({data: {type: "gate", enabled: true}});
recorder.process([[new Float32Array(128).fill(.25)]]);
recorder.port.onmessage({data: {type: "gate", enabled: false}});
worklet.currentFrame = 128;
recorder.process([[new Float32Array(128).fill(.9)]]);
assert.equal(messages.length, 1);
assert.equal(messages[0].frame, 0);
assert.equal(messages[0].samples.length, 128);
worklet.currentFrame = 1024;
recorder.port.onmessage({data: {type: "gate", enabled: true}});
recorder.process([[new Float32Array(128).fill(.5)]]);
recorder.port.onmessage({data: {type: "flush"}});
assert.equal(messages[1].frame, 1024);
assert.equal(messages[1].samples[0], .5);
assert.equal(messages[2].type, "flushed");
console.log("AudioWorklet: paused audio excluded, resume timestamps and flush acknowledgement passed.");
