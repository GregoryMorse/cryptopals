import assert from "node:assert/strict";
import {Timeline} from "../manimext/studio/timeline.mjs";

const timeline = new Timeline(3, 100);
const input = Float32Array.from({length: 800}, (_, index) => index / 1000);
const spans = [
  {audioStart: 2, audioEnd: 3, mediaStart: 0},
  {audioStart: 5, audioEnd: 6, mediaStart: 1},
];
timeline.write(input, 0, spans);
assert.equal(timeline.samples[0], input[200]);
assert.equal(timeline.samples[100], input[500]);
assert.equal(timeline.covered[199], 1);
assert.equal(timeline.covered[200], 0);
assert.equal(timeline.statistics().coverage_seconds, 2);
assert.equal(timeline.statistics().largest_gap_seconds, 1);

// Paused wall-clock time does not move the saved audio.
assert.equal(timeline.samples[99], input[299]);
assert.equal(timeline.samples[199], input[599]);

// A chapter retake replaces that chapter while preserving earlier samples.
timeline.clear(1, 2);
assert.equal(timeline.covered[100], 0);
timeline.write(new Float32Array(100).fill(.25), 8,
  [{audioStart: 8, audioEnd: 9, mediaStart: 1}]);
assert.equal(timeline.samples[100], .25);
assert.equal(timeline.samples[0], input[200]);

// Clip a block crossing the play boundary to exactly the active interval.
const partial = new Timeline(1, 100);
partial.write(new Float32Array(100).fill(.5), .5,
  [{audioStart: .75, audioEnd: 1, mediaStart: 0}]);
assert.equal(partial.statistics().coverage_seconds, .25);
assert.equal(partial.samples[0], .5);
assert.equal(partial.covered[25], 0);

const view = new DataView(timeline.wav());
assert.equal(view.getUint32(24, true), 100);
assert.equal(view.getUint32(40, true), 600);
assert.equal(view.getUint16(22, true), 1);
assert.equal(view.getInt16(44 + 100 * 2, true), 8192);
console.log("Audio timeline: pause, resume, boundary clipping, retake, PCM WAV passed.");

const restored = Timeline.fromWav(timeline.wav(), 3, timeline.statistics().gaps);
assert.equal(restored.covered[199], 1);
assert.equal(restored.covered[200], 0);
assert.equal(restored.statistics().coverage_seconds, 2);
assert.deepEqual(new Uint8Array(restored.wav()), new Uint8Array(timeline.wav()));
console.log("Saved take restoration preserves PCM samples and recording gaps.");
