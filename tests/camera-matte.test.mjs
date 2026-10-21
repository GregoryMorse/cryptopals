import assert from "node:assert/strict";
import {GREEN_MATTE, keyPixel, processPixels, normalizeMatte, CameraOverlay} from "../manimext/studio/matte.mjs";
import {CameraCapture} from "../manimext/studio/camera.mjs";

const green = {...GREEN_MATTE}, blue = {...green, color: "#0000ff"};
for (const matte of [green, blue]) {
  const background = matte.color === "#00ff00" ? [0, 255, 0] : [0, 0, 255];
  assert.equal(keyPixel(...background, matte)[3], 0, "Replacement is transparent");
  assert.deepEqual(keyPixel(0, 0, 0, matte), [0, 0, 0, 255], "Black clothes and hair survive");
  assert.deepEqual(keyPixel(255, 255, 255, matte), [255, 255, 255, 255]);
  assert.deepEqual(keyPixel(255, 0, 0, matte), [255, 0, 0, 255]);
}
assert.ok(keyPixel(45, 210, 45, green)[3] > 0 && keyPixel(45, 210, 45, green)[3] < 255);
assert.equal(keyPixel(45, 210, 45, {...green, blend: 0})[3], 255);
assert.deepEqual(normalizeMatte(undefined), {type: "opaque"}, "Old camera recordings remain opaque");
for (const value of [{...green, color: "black"}, {...green, color: "#000000"}, {...green, blend: NaN},
  {...green, type: "bad"}, {...green, similarity: .6}]) assert.throws(() => normalizeMatte(value));
const pixels = new Uint8ClampedArray([0, 255, 0, 255, 0, 0, 0, 255, 45, 210, 45, 255]);
processPixels(pixels, green);
assert.equal(pixels[3], 0); assert.equal(pixels[7], 255); assert.ok(pixels[11] > 0 && pixels[11] < 255);

// Exercise the actual fallback canvas path: cropped video -> real pixel processor -> alpha.
const originalPixels = new Uint8ClampedArray([0, 255, 0, 255, 0, 0, 0, 255]);
let displayed, cleared = 0, scaled = [];
const context = {clearRect() {cleared++;}, save() {}, restore() {}, translate() {},
  scale(...values) {scaled.push(values);}, drawImage() {}, getImageData() {return {data: originalPixels.slice()};},
  putImageData(frame) {displayed = frame.data;}};
const canvas = {width: 320, height: 180, clientWidth: 320, getContext: name => name === "2d" ? context : null};
const overlay = new CameraOverlay(canvas);
const source = {readyState: 2, videoWidth: 1920, videoHeight: 1080};
overlay.show(source, green, true); overlay.render(0);
assert.deepEqual([...displayed], [0, 127, 0, 0, 0, 0, 0, 255]);
assert.deepEqual(scaled, [[-1, 1]]);
overlay.show(null, green, false); assert.equal(canvas.hidden, true); assert.ok(cleared >= 2);

// Select Broadcast by name only after labels are available. Stop the temporary
// physical permission stream before attaching the preview or starting a recorder.
let permission = false, selected = [], physicalStops = 0, broadcastStops = 0;
const physical = {label: "Physical webcam", getSettings: () => ({deviceId: "physical", width: 1920, height: 1080}),
  stop() {physicalStops++;}};
const virtual = {label: "Camera (NVIDIA Broadcast)",
  getSettings: () => ({deviceId: "broadcast", width: 1920, height: 1080, frameRate: 30}),
  stop() {broadcastStops++;}};
const devices = [
  {kind: "videoinput", deviceId: "physical", label: permission ? physical.label : ""},
  {kind: "videoinput", deviceId: "broadcast", label: permission ? virtual.label : ""}
];
Object.defineProperty(globalThis, "navigator", {configurable: true, value: {mediaDevices: {
  enumerateDevices: async () => devices.map(device => ({...device, label: permission ? device.label || (device.deviceId === "broadcast" ? virtual.label : physical.label) : ""})),
  getUserMedia: async ({video}) => {
    const track = video.deviceId?.exact === "broadcast" ? virtual : physical;
    selected.push(track.label); permission = true;
    return {getVideoTracks: () => [track], getTracks: () => [track]};
  }
}}});
globalThis.MediaRecorder = class {};
const raw = {hidden: true, async play() {}};
const camera = new CameraCapture({currentTime: 0}, raw,
  {recording: {webcam_preferred_device: "NVIDIA Broadcast", webcam_matte: green}}, () => {});
await camera.acquire();
assert.deepEqual(selected, [physical.label, virtual.label]);
assert.equal(physicalStops, 1); assert.equal(camera.capture.device_label, virtual.label);
assert.equal(raw.srcObject.getVideoTracks()[0], virtual);
assert.equal(camera.manifest().matte.color, "#00ff00");
await camera.release(); assert.equal(broadcastStops, 1);

navigator.mediaDevices.enumerateDevices = async () => [{kind: "videoinput", deviceId: "physical", label: physical.label}];
await assert.rejects(camera.acquire(), /Broadcast camera was not found/);
assert.equal(camera.stream, null); assert.equal(raw.srcObject, null);
// Deliberate physical source selection is allowed; no silent fallback.
camera.deviceId = "physical"; await camera.acquire();
assert.equal(camera.capture.device_label, physical.label); await camera.release();
console.log("Camera transparency: green/blue alpha, black details, feathered edges, canvas fallback, Broadcast selection and missing-device handling passed.");
