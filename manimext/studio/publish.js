import {studioURL} from "./routing.mjs";
import {CameraCapture} from "./camera.mjs";
import {CameraOverlay, normalizeMatte} from "./matte.mjs";
import {moveLayer, resizeLayer} from "./placement.mjs";
import {mountTranscription} from "./transcription.mjs";

const $ = id => document.getElementById(id);
async function initialize() {
const take = location.pathname.split("/").at(-1);
const token = new URLSearchParams(location.search).get("token");
const baseURL = studioURL("/delivery/" + take);
const privateURL = path => path + "?token=" + encodeURIComponent(token);
const fileURL = name => privateURL(baseURL + "/files/" + name);
async function api(path, body) {
  const response = await fetch(studioURL(path), {method: "POST",
    headers: {"X-Studio-Token": token, "Content-Type": "application/json"}, body: JSON.stringify(body)});
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "Studio request failed");
  return data;
}
const poseStatus = (message, error = false) => { $("pose-status").textContent = message; $("pose-status").style.color = error ? "#eb6f92" : ""; };
const safe = fn => async (...args) => {try {await fn(...args);} catch (error) {poseStatus(error.message, true);}};
const response = await fetch(privateURL(baseURL + "/config"));
if (!response.ok) throw new Error("This publishing session is unavailable. Reopen it from the studio on port 8765.");
const config = await response.json();
document.title = config.title + " | YouTube package";
$("publish-brand").textContent = config.presentation?.brand || "MANIM / STUDIO";
let geometry = {...config.placement}, png = null, photoURL = null, capturing = false, thumbnailReady = false;
let events = null, saveChain = Promise.resolve(), revision = 0;
const camera = new CameraCapture($("pose-camera"), $("pose-camera"), config, poseStatus);
camera.enabled = true;
camera.deviceId = config.camera.device_id || "";
camera.matte = normalizeMatte(config.camera.matte || config.recording.webcam_matte);
const overlay = new CameraOverlay($("pose-overlay"), poseStatus);
$("mirror").checked = geometry.mirror;
function position() {
  const layer = $("camera-layer");
  Object.assign(layer.style, {left: geometry.x * 100 + "%", top: geometry.y * 100 + "%", width: geometry.width * 100 + "%"});
  $("pose-photo").style.transform = geometry.mirror ? "scaleX(-1)" : "";
  overlay.show(png ? null : camera.stream ? $("pose-camera") : null, camera.matte, geometry.mirror);
  layer.hidden = !png && !camera.stream;
}
function cameraControls() {
  for (const id of ["instant", "timer"]) $(id).disabled = capturing || !thumbnailReady || !camera.stream;
  $("open-camera").disabled = capturing || Boolean(camera.stream);
  $("close-camera").disabled = capturing || !camera.stream;
}
function download(id, name, enabled) {
  const link = $(id); link.classList.toggle("disabled", !enabled); link.setAttribute("aria-disabled", String(!enabled));
  if (enabled) {link.href = fileURL(name); if (id !== "offline-page") link.download = name;} else link.removeAttribute("href");
}
function savePose() {
  if (!png) return;
  const current = {...geometry}, image = png, id = ++revision;
  poseStatus("Saving your thumbnail…");
  saveChain = saveChain.catch(() => {}).then(async () => {
    const result = await fetch(baseURL + "/thumbnail", {method: "POST",
      headers: {"X-Studio-Token": token, "X-Thumbnail-Placement": JSON.stringify(current)}, body: image});
    const data = await result.json();
    if (!result.ok) throw new Error(data.error || "Thumbnail save failed");
    if (id === revision) {
      poseStatus("Thumbnail saved · 3840 × 2160 · " + (data.bytes / 1e6).toFixed(2) + " MB");
      download("download-thumbnail", config.artifacts.thumbnail, true);
    }
  }).catch(error => poseStatus(error.message, true));
}
function displayPose(image) {
  png = image;
  if (photoURL) URL.revokeObjectURL(photoURL);
  photoURL = URL.createObjectURL(png); $("pose-photo").src = photoURL; $("pose-photo").hidden = false;
  position();
}
async function openCamera() {
  let inherited;
  try {inherited = window.opener?.studioThumbnailCamera?.();} catch { /* A separately opened page acquires its own camera. */ }
  if (inherited?.stream?.active) {
    camera.stream = new MediaStream(inherited.stream.getVideoTracks().map(track => track.clone()));
    camera.matte = normalizeMatte(inherited.matte); $("pose-camera").srcObject = camera.stream;
    await $("pose-camera").play();
  } else await camera.acquire();
  // The raw stream is never displayed, even briefly: show only the keyed overlay.
  $("pose-camera").hidden = true;
  if (png) {png = null; $("pose-photo").hidden = true;}
  position(); cameraControls();
  const video = $("pose-camera");
  poseStatus("Live camera · " + video.videoWidth + " × " + video.videoHeight + " · capture now or use the 3-second countdown.");
}
async function capture() {
  const video = $("pose-camera");
  if (!camera.stream || !video.videoWidth || video.readyState < 2) throw new Error("Wait for the live camera to show a frame.");
  const width = Math.floor(Math.min(video.videoWidth, video.videoHeight * 16 / 9, 3840) / 16) * 16;
  const height = width * 9 / 16;
  const canvas = document.createElement("canvas"); canvas.width = width; canvas.height = height;
  const context = canvas.getContext("2d", {willReadFrequently: true});
  const scale = Math.max(width / video.videoWidth, height / video.videoHeight);
  const w = video.videoWidth * scale, h = video.videoHeight * scale;
  context.drawImage(video, (width - w) / 2, (height - h) / 2, w, h);
  const frame = context.getImageData(0, 0, width, height);
  const worker = new Worker(studioURL("/portrait-worker.mjs"), {type: "module"});
  const result = await new Promise((resolve, reject) => {
    worker.onmessage = ({data}) => data.error ? reject(new Error(data.error)) : resolve(data);
    worker.onerror = event => reject(new Error(event.message || "Camera capture processing failed"));
    worker.postMessage({width, height, buffer: frame.data.buffer, matte: camera.matte}, [frame.data.buffer]);
  }).finally(() => worker.terminate());
  displayPose(result.png); await camera.release(); position(); savePose();
}
async function takePhoto(seconds) {
  capturing = true; cameraControls();
  try {
    for (let i = seconds; i > 0; i--) {
      $("countdown").hidden = false; $("countdown").textContent = i;
      await new Promise(resolve => setTimeout(resolve, 1000));
    }
    $("countdown").hidden = true; poseStatus("Processing your full-resolution pose…");
    await capture();
  } finally {capturing = false; $("countdown").hidden = true; cameraControls();}
}
$("open-camera").onclick = safe(openCamera);
$("close-camera").onclick = safe(async () => {await camera.release(); position(); cameraControls(); poseStatus("Camera stopped. Start camera to pose again.");});
$("instant").onclick = safe(() => takePhoto(0));
$("timer").onclick = safe(() => takePhoto(3));
for (const corner of ["left", "right"]) $(corner).onclick = () => {
  geometry = {...config.thumbnail.portrait_presets["bottom-" + corner], mirror: $("mirror").checked};
  position(); savePose();
};
$("mirror").onchange = () => {geometry.mirror = $("mirror").checked; position(); savePose();};
const layer = $("camera-layer");
let gesture = null;
layer.addEventListener("pointerdown", event => {
  if (capturing || event.button !== 0) return;
  event.preventDefault(); layer.focus(); layer.setPointerCapture(event.pointerId);
  gesture = {id: event.pointerId, x: event.clientX, y: event.clientY, original: {...geometry}, corner: event.target.dataset.corner};
});
layer.addEventListener("pointermove", event => {
  if (!gesture || event.pointerId !== gesture.id) return;
  const bounds = $("thumbnail-stage").getBoundingClientRect();
  const dx = (event.clientX - gesture.x) / bounds.width, dy = (event.clientY - gesture.y) / bounds.height;
  geometry = gesture.corner ? resizeLayer(gesture.original, gesture.corner, dx, dy) : moveLayer(gesture.original, dx, dy);
  position();
});
for (const name of ["pointerup", "pointercancel", "lostpointercapture"]) layer.addEventListener(name, () => {
  if (!gesture) return; gesture = null; savePose();
});
layer.addEventListener("keydown", event => {
  const step = event.shiftKey ? .02 : .005;
  const moves = {ArrowLeft: [-step, 0], ArrowRight: [step, 0], ArrowUp: [0, -step], ArrowDown: [0, step]};
  if (moves[event.key]) geometry = moveLayer(geometry, ...moves[event.key]);
  else if (["+", "=", "-"].includes(event.key)) geometry = resizeLayer(geometry, "se", event.key === "-" ? -step : step, 0);
  else return;
  event.preventDefault(); position(); savePose();
});
function fields() {$("copy-field").value = config.fields[$("field-choice").value]; $("copy-status").textContent = "";}
$("field-choice").onchange = fields; fields();
$("copy").onclick = safe(async () => {
  try {await navigator.clipboard.writeText($("copy-field").value); $("copy-status").textContent = "Copied";}
  catch {$("copy-field").focus(); $("copy-field").select(); $("copy-status").textContent = "Press Ctrl+C to copy";}
});
for (const [key, value] of Object.entries(config.fields)) {
  if (["title", "description", "tags", "pinned_comment"].includes(key)) continue;
  const dt = document.createElement("dt"), dd = document.createElement("dd");
  dt.textContent = key.replaceAll("_", " "); dd.textContent = value;
  $("settings").append(dt, dd);
}
function updateExport(state) {
  $("export-progress").value = state.percent; $("export-percent").textContent = state.percent.toFixed(1) + "%";
  $("export-status").textContent = state.message;
  $("export-title").textContent = state.status === "ready" ? "Your package is ready" : state.status === "error" ? "Export needs attention" : state.status === "cancelled" ? "Export stopped" : "Preparing your package";
  const active = ["queued", "running", "cancelling"].includes(state.status);
  $("cancel").hidden = !active; $("retry").hidden = !["error", "cancelled"].includes(state.status);
  $("cancel").disabled = state.status === "cancelling";
  if (state.thumbnail_ready && !thumbnailReady) {
    thumbnailReady = true; $("thumbnail-base").src = fileURL("thumbnail-base.png"); $("waiting").hidden = true;
    download("download-thumbnail", config.artifacts.thumbnail, true); cameraControls();
  }
  const ready = state.status === "ready";
  download("download-video", config.artifacts.video, ready);
  download("download-captions", config.artifacts.captions, ready);
  download("offline-page", "UPLOAD.html", ready);
  if (ready) {$("film-preview").hidden = false; $("finished-video").src = fileURL(config.artifacts.video);}
  if (["ready", "error", "cancelled"].includes(state.status)) events?.close();
}
async function startExport() {
  const state = await api("/delivery/start", {take});
  updateExport(state);
  events?.close();
  if (state.status === "ready") return;
  events = new EventSource(privateURL(baseURL + "/events"));
  events.onmessage = event => updateExport(JSON.parse(event.data));
  events.onerror = () => {$("export-status").textContent = "Reconnecting to the studio on port 8765. If it was restarted, reopen this publishing window from the studio.";};
}
$("retry").onclick = safe(startExport);
$("cancel").onclick = safe(async () => updateExport(await api("/delivery/cancel", {take})));
const closeTranscription = mountTranscription({config: config.transcription, take, api, privateURL, baseURL});
function tick(time) {overlay.render(time); requestAnimationFrame(tick);}
position(); cameraControls(); requestAnimationFrame(tick);
window.addEventListener("pagehide", () => {closeTranscription(); events?.close(); camera.release(); if (photoURL) URL.revokeObjectURL(photoURL);});
await startExport().catch(error => { $("export-status").textContent = error.message; $("retry").hidden = false; });
if (config.has_portrait) {
  const response = await fetch(fileURL("portrait.png"));
  if (response.ok) {displayPose(await response.blob()); poseStatus("Saved pose restored. Start camera to take a new pose.");}
} else await openCamera().catch(error => poseStatus(error.message + " Start camera when Broadcast is ready.", true));

}
initialize().catch(error => {
  $("export-title").textContent = "Reconnect to the studio";
  $("export-status").textContent = error.message;
  $("pose-status").textContent = "Return to the studio and click Prepare YouTube package.";
  $("cancel").hidden = true;
  $("open-camera").disabled = true;
});
