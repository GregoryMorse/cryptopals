import assert from "node:assert/strict";
import {Timeline} from "../manimext/studio/timeline.mjs";
import {Prompter} from "../manimext/studio/pacing.mjs";
import {CameraCapture, recordingBitrate, eraseClips} from "../manimext/studio/camera.mjs";
import {NarrationRecorder} from "../manimext/studio/recording.mjs";
import {TakePreview, clipAt} from "../manimext/studio/preview.mjs";
import {migrateTake, continuationPosition} from "../manimext/studio/session.mjs";

// Metering must never scan an episode on an animation frame.
const aggregate = new Timeline(10, 100);
aggregate.write(new Float32Array(500).fill(.5), 0, [{audioStart: 0, audioEnd: 5, mediaStart: 0}]);
aggregate.write(new Float32Array(200).fill(1), 0, [{audioStart: 0, audioEnd: 2, mediaStart: 1}]);
aggregate.clear(2, 2.5);
const energy = aggregate.samples.reduce((sum, x) => sum + x * x, 0);
assert.equal(aggregate.metrics().coverage_seconds, 4.5);
assert.equal(aggregate.metrics().clipped_samples, 150);
assert.ok(Math.abs(aggregate.metrics().rms_dbfs - 10 * Math.log10(energy / 450)) < 1e-10);
aggregate.samples = new Proxy(aggregate.samples, {get(target, name) {if (name === "length") return 1000; throw new Error("Live meter scanned the samples");}});
aggregate.covered = new Proxy(aggregate.covered, {get(target, name) {
  if (name === "length") return 1000;
  throw new Error("Live meter scanned the coverage");
}});
const start = performance.now();
for (let i = 0; i < 10000; i++) aggregate.metrics();
assert.ok(performance.now() - start < 500);

// Revisions move only unchanged chapters; camera source offsets follow the move.
const original = new Timeline(4, 100);
original.write(new Float32Array(400).fill(.25), 0, [{audioStart: 0, audioEnd: 4, mediaStart: 0}]);
original.clear(2.5, 3);
const old = [
  {key: "a", start: 0, end: 2, duration: 2, narration: "old words"},
  {key: "b", start: 2, end: 4, duration: 2, narration: "keep these words"}
];
const next = [
  {key: "new", start: 0, end: 1, duration: 1, narration: "new chapter"},
  {key: "a", start: 1, end: 3, duration: 2, narration: "changed words"},
  {key: "b", start: 3, end: 5, duration: 2, narration: "keep these words"}
];
const migrated = migrateTake(original, [{file: "x.webm", media_start: 1, media_end: 4, source_in: 2}], old, next, 5);
assert.deepEqual(migrated.kept, ["b"]);
assert.equal(migrated.timeline.covered[299], 0);
assert.equal(migrated.timeline.covered[300], 1);
assert.equal(migrated.timeline.covered[350], 0);
assert.equal(migrated.timeline.samples[450], .25);
assert.deepEqual(migrated.clips, [{file: "x.webm", media_start: 3, media_end: 5, source_in: 3}]);
assert.equal(continuationPosition(4.99, migrated.timeline), 0);
assert.equal(continuationPosition(3, migrated.timeline), 3);

// Prompter: unchanged words incur no class writes or repeated layout measurements.
let writes = 0, measurements = 0, wordIndex = 0;
class Word {
  constructor() {this.index = wordIndex++; this.style = {setProperty() {}};}
  set className(value) {writes++; this.value = value;}
  append(...nodes) {this.children = nodes;}
  get offsetTop() {measurements++; return Math.floor(this.index / 4) * 30;}
}
globalThis.document = {createElement: () => new Word(), createTextNode: text => ({text})};
const element = {scrollTop: 0, clientHeight: 90, scrollHeight: 780, replaceChildren(...nodes) {this.nodes = nodes;}};
const prompter = new Prompter(element, {style: {}}, {setAttribute() {}}, {textContent: ""}, {checked: true});
prompter.setCue({key: "test", start: 0, duration: 100, narration: Array.from({length: 100}, (_, i) => "word" + i).join(" ")});
prompter.update(0, 0);
const initialWrites = writes;
for (let i = 1; i < 20; i++) prompter.update(.1, i * 50);
assert.equal(writes, initialWrites);
assert.equal(measurements, 100);
prompter.update(60, 1100);
assert.equal(element.scrollTop, 420);
// Current line is row two; the following line is already fully visible.
assert.equal(prompter.positions[60] - element.scrollTop, 30);
assert.equal(prompter.positions[64] - element.scrollTop, 60);
// The next line is visible throughout the current line, including its last word.
prompter.update(63.9, 1110);
assert.equal(element.scrollTop, 420);
assert.equal(prompter.positions[64] - element.scrollTop, 60);
prompter.update(64, 1120);
assert.equal(element.scrollTop, 450);
// The final line still occupies the middle row because of bottom breathing room.
prompter.update(99, 1130);
assert.equal(element.scrollTop, 690);
prompter.follow.checked = false;
element.scrollTop = 150; prompter.update(80, 1140);
assert.equal(element.scrollTop, 150);
prompter.follow.checked = true; prompter.update(80, 1145);
assert.equal(element.scrollTop, 570);
prompter.update(0, 1150);
assert.equal(prompter.words[1].value, "");
assert.equal(element.scrollTop, 0);
assert.equal(measurements, 100);

// Adjacent chapters keep the next spoken line visible at both chapter boundaries.
const contextual = new Prompter(element, {style: {}}, {setAttribute() {}}, {textContent: ""}, {checked: true});
const nextCue = {narration: "Next chapter opens with a visible line."};
contextual.setCue({key: "context", start: 0, duration: 12, narration: Array(12).fill("word").join(" ")},
  {narration: "Previously read text."}, nextCue);
element.scrollHeight = 180;
contextual.words.forEach((word, i) => {word.getBoundingClientRect = () => ({top: 60 + Math.floor(i / 4) * 30 - element.scrollTop});});
contextual.leadingWord.getBoundingClientRect = () => ({top: -element.scrollTop});
contextual.update(0);
assert.equal(element.scrollTop, 30);
assert.equal(contextual.positions[0] - element.scrollTop, 30);
contextual.update(11);
assert.equal(element.scrollTop, 90);
assert.equal(contextual.positions[11] - element.scrollTop, 30);
assert.equal(element.nodes.at(-1).textContent, nextCue.narration);

class Media extends EventTarget {
  constructor() {super(); this.currentTime = 0; this.paused = true; this.ended = false;
    this.duration = 100; this.readyState = 1; this.hidden = false; this.playCalls = 0;}
  async play() {this.paused = false; this.playCalls++; this.dispatchEvent(new Event("playing"));}
  pause() {if (!this.paused) {this.paused = true; this.dispatchEvent(new Event("pause"));}}
  load() {this.dispatchEvent(new Event("loadedmetadata"));}
  removeAttribute(name) {delete this[name];}
}
// Preview joins voice, camera, gaps and latest retakes without recording feedback.
const film = new Media(), voice = new Media(), face = new Media(), frame = {hidden: false};
const preview = new TakePreview(film, voice, face, frame, {token: "private token"});
preview.setAudio(new Blob(["audio"]));
film.currentTime = 12; film.paused = false;
const clips = [{file: "old.webm", media_start: 10, media_end: 20, source_in: 2},
  {file: "new.webm", media_start: 14, media_end: 16, source_in: .5}];
preview.update(clips, 12, true, false, true);
assert.equal(voice.currentTime, 12); assert.equal(face.currentTime, 4);
assert.equal(face.paused, false); assert.equal(frame.hidden, false);
assert.ok(face.src.endsWith("?token=private%20token"));
film.currentTime = 15; preview.update(clips, 15, false, false, true);
assert.equal(preview.selected.file, "new.webm");
assert.equal(face.currentTime, 1.5); assert.equal(voice.paused, true);
preview.update(clips, 21, true, false, true);
assert.equal(frame.hidden, true); assert.equal(face.hidden, true);
preview.update(clips, 12, true, true, true);
assert.equal(voice.paused, true); assert.equal(face.paused, true);
assert.equal(clipAt(clips, 20), null);
preview.setAudio(null);

let requested, applied, stoppedTracks = 0;
const track = {
  getCapabilities: () => ({width: {max: 3840}, height: {max: 2160}, resizeMode: ["none"]}),
  applyConstraints: async constraints => {applied = constraints;},
  getSettings: () => ({width: 3840, height: 2160, frameRate: 30}),
  stop: () => {stoppedTracks++;}
};
Object.defineProperty(globalThis, "navigator", {configurable: true, value: {mediaDevices: {
  getSupportedConstraints: () => ({resizeMode: true}),
  getUserMedia: async constraints => {requested = constraints; return {getVideoTracks: () => [track], getTracks: () => [track]};}
}}});
let recordingOptions, uploads = 0, releaseUpload;
globalThis.fetch = async () => {
  const index = ++uploads;
  if (index === 1) await new Promise(resolve => {releaseUpload = resolve;});
  return {ok: true, json: async () => ({file: "camera-" + String(index).padStart(32, "0") + ".webm",
    sha256: "hash" + index, width: 3840, height: 2160})};
};
globalThis.MediaRecorder = class {
  static isTypeSupported() {return true;}
  constructor(stream, options) {recordingOptions = options; this.state = "inactive";}
  start() {this.state = "recording";}
  stop() {
    this.state = "inactive"; this.ondataavailable({data: new Blob(["webm"])});
    queueMicrotask(() => this.onstop());
  }
};
const cameraFilm = new Media(), live = new Media();
const capture = new CameraCapture(cameraFilm, live, {token: "secret", recording: {webcam_segment_seconds: 1000}}, () => {});
await capture.acquire();
assert.equal(requested.video.width.ideal, 16384);
assert.equal(applied.width.ideal, 3840);
assert.equal(applied.resizeMode.ideal, "none");
assert.deepEqual(capture.capture, {width: 3840, height: 2160, frame_rate: 30, bitrate: recordingBitrate(3840, 2160)});
assert.ok(recordingBitrate(3840, 2160) > recordingBitrate(1920, 1080));
cameraFilm.paused = false; capture.start();
assert.equal(recordingOptions.videoBitsPerSecond, capture.capture.bitrate);
cameraFilm.currentTime = 1; capture.stop();
await new Promise(resolve => setTimeout(resolve, 0));
capture.start(); cameraFilm.currentTime = 2; capture.stop();
await new Promise(resolve => setTimeout(resolve, 0));
releaseUpload(); await capture.settle();
assert.equal(capture.clips.length, 2);
assert.ok(capture.clips.every(clip => clip.file && clip.width === 3840));
// Preserving nonoverlapping object identity is essential for pending uploads.
assert.equal(eraseClips(capture.clips, 3, 4)[0], capture.clips[0]);
await capture.release(); assert.equal(stoppedTracks, 1);
// Shortened timer exercises the same automatic segment restart used in long takes.
await capture.acquire(); capture.segmentSeconds = .015;
cameraFilm.currentTime = 2; capture.start();
await new Promise(resolve => setTimeout(resolve, 8)); cameraFilm.currentTime = 2.1;
await new Promise(resolve => setTimeout(resolve, 30));
assert.ok(capture.active, "Continuous capture restarted after a segment upload");
cameraFilm.currentTime = 2.2; await capture.settle();
assert.ok(capture.clips.length >= 4);
assert.ok(capture.clips.every(clip => clip.file && clip.sha256));
await capture.release();

// The real recorder controller starts playback immediately and preserves a take.
let micStops = 0;
navigator.mediaDevices.getUserMedia = async () => ({getTracks: () => [{stop() {micStops++;}}]});
globalThis.AudioContext = class {
  constructor() {this.sampleRate = 48000; this.currentTime = 0; this.state = "running";
    this.destination = {}; this.audioWorklet = {addModule: async () => {}};}
  async resume() {}
  createMediaStreamSource() {return {connect() {}, disconnect() {}};}
  async close() {this.state = "closed";}
};
globalThis.AudioWorkletNode = class {
  constructor() {this.messages = []; this.port = {postMessage: message => {
    this.messages.push(message);
    if (message.type === "flush") queueMicrotask(() => this.port.onmessage({data: {type: "flushed"}}));
  }};}
  connect() {} disconnect() {}
};
const recordFilm = new Media();
const recordCamera = {enabled: false, clips: [{file: "old", media_start: 0, media_end: 1, source_in: 0}],
  acquire: async () => {}, start() {}, stop() {}, release: async () => {}, settle: async () => {}};
const record = new NarrationRecorder(recordFilm, recordCamera, () => {});
const take = new Timeline(1);
await record.start(take, 0);
assert.equal(recordFilm.paused, false);
record.context.currentTime = .1; recordFilm.currentTime = .1;
record.node.port.onmessage({data: {frame: 0, samples: new Float32Array(4800).fill(.25)}});
record.pause();
record.node.port.onmessage({data: {frame: 4800, samples: new Float32Array(4800).fill(.9)}});
assert.equal(take.covered[4800], 0);
await record.stop();
assert.equal(micStops, 1);
await record.start(take, .5);
assert.equal(recordFilm.paused, false); assert.equal(recordFilm.currentTime, .5);
assert.equal(take.samples[0], .25);
record.context.currentTime = .1; recordFilm.currentTime = .6;
record.node.port.onmessage({data: {frame: 0, samples: new Float32Array(4800).fill(.5)}});
await record.stop();
assert.equal(take.samples[24000], .5); assert.equal(take.samples[0], .25);
assert.equal(take.metrics().coverage_seconds, .2);
assert.equal(micStops, 2);
assert.deepEqual(recordCamera.clips.map(x => [x.media_start, x.media_end]), [[.1, .5], [.6, 1]]);
// A native video seek closes capture at the old recording clock, not the new position.
let closedAt;
recordCamera.stop = time => {closedAt = time;};
await record.start(take, .2);
record.context.currentTime = .1; recordFilm.currentTime = .9;
recordFilm.dispatchEvent(new Event("seeking"));
assert.ok(Math.abs(closedAt - .3) < 1e-10);
await record.stop();
console.log("Studio regression checks: immediate continuation, paused capture, retake preservation, synchronized preview, maximum camera mode, pending segments, migration, incremental meters and smooth prompter passed.");
