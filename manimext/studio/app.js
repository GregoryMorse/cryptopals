import {mountPlanPicker} from "./plan-picker.mjs";
import {studioURL} from "./routing.mjs";
import {Timeline} from "./timeline.mjs";
import {RetakeCleanup} from "./retakes.mjs";
import {CameraCapture} from "./camera.mjs";
import {CameraOverlay, GREEN_MATTE, normalizeMatte} from "./matte.mjs";
import {Prompter, startFrames} from "./pacing.mjs";
import {TakePreview} from "./preview.mjs";
import {NarrationRecorder} from "./recording.mjs";
import {continuationPosition, migrateTake} from "./session.mjs";
import {BrowserSpeech, DeepgramSpeech, ScriptFollower, VisualDirector} from "./speech.mjs";

const $ = id => document.getElementById(id), video = $("video");
video.muted = true;
const config = await (await fetch(studioURL("/config"))).json();
let planPicker = null;
let timeline = null, blob = null, listenURL = null, busy = false, savedTake = false;
let savedTakeId = config.latest_saved_take || null;
if (savedTakeId) savedTake = true;
let cameraMonitoring = false;
let voiceAt = -Infinity, progressAt = performance.now(), speechHealth = {state:"ready"};
let lastFrameError = -Infinity;
const frameErrors = [];
let currentCue = config.cues[0], lastCue = "", lastUI = 0, lastStats = 0;
const stamp = time => String(Math.floor(time / 60)).padStart(2, "0") + ":" + String(Math.floor(time % 60)).padStart(2, "0");
const status = (text, error = false) => {$("status").textContent = text; $("status").classList.toggle("error", error);};
const safe = fn => async (...args) => {try {return await fn(...args);} catch (error) {status(error.message, true);}};
const camera = new CameraCapture(video, $("webcam"), config, status);
const cleanup = new RetakeCleanup(config, camera, status);
await cleanup.sync();
const preview = new TakePreview(video, $("take-audio"), $("recorded-webcam"), $("camera-frame"), config);
const overlay = new CameraOverlay($("camera-overlay"), status);
const prompter = new Prompter($("narration"), $("pace-fill"), $("pace"), $("pace-clock"), $("follow"));
const recorder = new NarrationRecorder(video, camera, status, samples => {
  let peak = 0, energy = 0;
  for (const value of samples) {peak = Math.max(peak, Math.abs(value)); energy += value * value;}
  if (energy / Math.max(1, samples.length) > .0001) voiceAt = performance.now();
  $("level").style.transform = "scaleX(" + Math.min(1, peak * 1.8) + ")";
  $("level").style.background = peak >= .99 ? "#eb6f92" : "#55d6be";
  if (recorder.natural) liveRecognizer?.writePCM?.(samples);
  savedTake = false;
  if (performance.now() - lastStats > 500) {refreshStats(); lastStats = performance.now();}
});
let speechTake = null, liveRecognizer = null, autoStop = null;
const follower = new ScriptFollower(config.cues);
const director = new VisualDirector(video, () => recorder.currentTime, config.speech.beats);
const naturalMode = () => $("narration-mode").value !== "timed";
const speechMarkers = [];
function speechResult(text, id, final, time) {
  if (!recorder.active || !recorder.natural || recorder.paused) return;
  const before = follower.read;
  follower.match(text, id, final);
  if (follower.read !== before) {
    speechMarkers.push({read: follower.read, time, final}); progressAt = performance.now();
  }
  director.update(follower.read);
  if (final && follower.position().complete) status("Script complete. Stop when you have finished speaking.");
}
function speechTracker() {
  if ($("narration-mode").value === "deepgram") return new DeepgramSpeech(speechResult, status, async () => {
    const response = await fetch(studioURL("/speech/session"), {method: "POST", headers: {"X-Studio-Token": config.token, "Content-Type": "application/json"}, body: "{}"});
    const data = await response.json(); if (!response.ok) throw new Error(data.error); return data;
  }, () => recorder.currentTime);
  return new BrowserSpeech(speechResult, status, () => recorder.currentTime, {
    onState: state => {speechHealth = state;},
    onBoundary: () => follower.commit(),
    hasVoice: () => recorder.active && !recorder.paused && performance.now() - voiceAt < 1500
  });
}
function spokenSource(time) {
  const segment = speechTake?.segments.find(part => part.start <= time && time < part.end)
    || speechTake?.segments.at(-1);
  return segment ? segment.source_start + Math.max(0, Math.min(1, (time - segment.start) / (segment.end - segment.start))) * (segment.source_end - segment.source_start) : 0;
}
function spokenRead(time) {
  return [...(speechTake?.words || [])].reverse().find(marker => marker.time <= time)?.read || 0;
}
function startSpeech() {
  liveRecognizer ||= speechTracker();
  try {liveRecognizer.start();} catch (error) {status(error.message + " Recording continues; use Next sentence.", true);}
}
function startNaturalState(position = 0) {
  const prefix = (speechTake?.segments || []).filter(segment => segment.start < position)
    .map(segment => ({...segment, end: Math.min(position, segment.end),
      source_end: segment.source_start + Math.max(0, Math.min(1, (position - segment.start) / (segment.end - segment.start))) * (segment.source_end - segment.source_start)}));
  const markers = (speechTake?.words || []).filter(marker => marker.time <= position);
  const read = markers.at(-1)?.read || 0;
  const cues = Object.fromEntries(Object.entries(speechTake?.cue_times || {}).filter(([, time]) => time <= position));
  follower.reset(read); speechMarkers.splice(0, speechMarkers.length, ...markers);
  const events = (speechTake?.events || []).filter(event => event.time <= position);
  const previousVisual = (speechTake?.segments || []).find(segment => segment.start <= position && position < segment.end)
    || speechTake?.segments.at(-1);
  director.reset(); director.segments = prefix; director.events = events.map(event => ({...event}));
  if (previousVisual) {
    const beat = [...config.speech.beats].reverse().find(item => item.word <= read) || config.speech.beats[0];
    director.lastKey = beat.key; director.limit = beat.source_end;
    const fraction = Math.max(0, Math.min(1, (position - previousVisual.start) / (previousVisual.end - previousVisual.start)));
    director.suspended = {hold: previousVisual.source_end === previousVisual.source_start || fraction >= 1,
      source_resume: previousVisual.source_start + fraction * (previousVisual.source_end - previousVisual.source_start)};
  }
  speechTake = {mode: "speech", source_duration: config.duration, segments: [], cue_times: {...cues}, words: speechMarkers, provider: $("narration-mode").value};
  if (!Object.keys(cues).length) speechTake.cue_times[config.cues[0].key] = 0;
}
function restartSpeech() {
  if (!recorder.active || !recorder.natural || recorder.paused) return;
  follower.commit(); progressAt = performance.now();
  if (liveRecognizer?.restart) liveRecognizer.restart();
  else {liveRecognizer?.stop(); startSpeech();}
  status("Speech tracking restarted. Microphone, webcam and this take keep recording.");
}
$("restart-speech").onclick = safe(restartSpeech);
$("next-sentence").onclick = () => {
  if (!recorder.active || !recorder.natural || recorder.paused) return;
  follower.advance(); speechMarkers.push({read: follower.read, time: recorder.currentTime, final: true, manual: true});
  director.update(follower.read); restartSpeech(); update();
};
$("narration-mode").onchange = () => {
  if (recorder.active) return;
  liveRecognizer?.stop(); liveRecognizer = null; follower.reset(); update();
};

$("camera-enabled").checked = camera.enabled;
$("camera-corner").value = camera.corner;
camera.onDevices = devices => {
  const picker = $("camera-device"), chosen = camera.deviceId;
  picker.replaceChildren();
  const automatic = document.createElement("option");
  automatic.value = ""; automatic.textContent = "Automatic: NVIDIA Broadcast"; picker.append(automatic);
  for (const device of devices) {
    if (!device.deviceId) continue;
    const option = document.createElement("option"); option.value = device.deviceId;
    option.textContent = device.label || "Camera (grant camera access to see its name)"; picker.append(option);
  }
  picker.value = chosen;
};
function matteControls() {
  $("camera-background").value = camera.matte.type === "opaque" ? "opaque" : camera.matte.color === "#0000ff" ? "blue" : "green";
  for (const field of ["similarity", "blend", "spill"]) {
    const number = camera.matte[field] ?? GREEN_MATTE[field];
    $("matte-" + field).value = number; $(field + "-value").value = number.toFixed(2);
    $("matte-" + field).disabled = camera.matte.type === "opaque" || recorder.active || busy;
  }
}
matteControls();
camera.refreshDevices().catch(error => status(error.message, true));
navigator.mediaDevices?.addEventListener?.("devicechange", () => camera.refreshDevices().catch(() => {}));
$("seek").max = config.duration;
$("preview-quality").textContent = "Preview " + config.video.width + " x " + config.video.height + " / final 4K";
document.title = config.title + " | Narration studio";
$("studio-brand").textContent = config.presentation?.brand || "MANIM / STUDIO";
$("episode-label").textContent = config.presentation?.episode_label || config.episode;
$("film-title").textContent = config.presentation?.heading || config.title;

function controls() {
  planPicker?.setDisabled(busy || recorder.active);
  $("record").disabled = busy; $("play").disabled = busy;
  const continueAt = timeline ? speechTake ? preview.audio.currentTime : continuationPosition(video.currentTime, timeline) : null;
  $("continue").disabled = busy || recorder.active || continueAt === null;
  $("continue").textContent = "Continue at " + stamp(continueAt ?? video.currentTime);
  $("continue").title = "Resume recording immediately at the playhead. Existing audio is preserved until overwritten.";
  $("replace").disabled = busy || !timeline || (recorder.active && recorder.natural);
  $("replace").textContent = speechTake ? "Rerecord from chapter" : "Rerecord chapter";
  $("narration-mode").disabled = busy || recorder.active;
  $("next-sentence").disabled = busy || !recorder.active || !recorder.natural || recorder.paused;
  $("restart-speech").disabled = busy || !recorder.active || !recorder.natural || recorder.paused;
  const labels = {ready:"Ready", starting:"Connecting", listening:"Listening", tracking:"Tracking",
    recovering:"Reconnecting", blocked:"Unavailable", stopped:"Paused"};
  let tracking = labels[speechHealth.state] || speechHealth.state;
  if (recorder.active && recorder.natural && $("narration-mode").value === "browser" &&
      speechHealth.state === "tracking" && performance.now() - progressAt > 8000 &&
      performance.now() - voiceAt < 1500 && !follower.position().complete) tracking = "No script match ? Next sentence or restart";
  const text = !recorder.active ? "Speech tracking ready" : !recorder.natural ? "Timed guide"
    : recorder.paused ? "Capture paused" : $("narration-mode").value === "deepgram" ? "Deepgram speech tracking"
    : "Browser speech ? " + tracking;
  if ($("speech-state").textContent !== text) $("speech-state").textContent = text;
  $("seek").disabled = recorder.active && recorder.natural;
  $("save").disabled = busy || recorder.active || !blob;
  $("prepare-delivery").disabled = busy || recorder.active || !savedTake || !savedTakeId;
  $("delivery-hint").textContent = savedTake && savedTakeId
    ? "Saved take ready. Export and pose in the publishing window."
    : "Save or load a take to export and pose for the thumbnail."
  $("load-button").disabled = busy || recorder.active;
  $("preview-start").disabled = busy || recorder.active || !timeline;
  $("camera-enabled").disabled = busy;
  $("camera-device").disabled = busy || recorder.active;
  $("camera-background").disabled = busy || recorder.active;
  $("camera-refresh").disabled = busy || recorder.active;
  $("camera-test").disabled = busy || recorder.active || !camera.enabled;
  $("camera-test").textContent = cameraMonitoring ? "Close camera test" : "Test camera";
  matteControls();
  config.cues.forEach((cue, index) => {
    const button = document.querySelector('#chapters button[data-key="' + cue.key + '"]');
    if (!button) return;
    const prefix = speechTake && cue.key in speechTake.cue_times ? stamp(speechTake.cue_times[cue.key])
      : naturalMode() || speechTake ? String(index + 1).padStart(2, "0") : stamp(cue.start);
    const label = prefix + "  " + cue.title;
    if (button.textContent !== label) button.textContent = label;
  });
  $("record").textContent = recorder.active ? "Stop recording" : "Record new take";
  const isPaused = recorder.active && recorder.natural ? recorder.paused : speechTake ? preview.audio.paused : video.paused;
  $("play").textContent = isPaused ? (recorder.active ? "Resume recording" : timeline ? "Play take preview" : "Play animation") : "Pause";
  $("listen").hidden = recorder.active || !blob;
  $("download").hidden = recorder.active || !blob;
}
async function task(fn) {
  if (busy) return;
  busy = true; controls();
  try {await fn();} finally {busy = false; update();}
}
function refreshStats() {
  if (!timeline) return;
  const stats = timeline.metrics();
  $("coverage").textContent = (speechTake ? stamp(stats.coverage_seconds) + " recorded" : (100 * stats.coverage_seconds / config.duration).toFixed(1) + "% captured")
    + " | RMS " + stats.rms_dbfs.toFixed(0) + " dBFS | " + stats.clipped_samples + " clipped samples";
}
function cameraLayout() {
  const live = camera.enabled && camera.stream && (recorder.active || cameraMonitoring);
  const source = live ? $("webcam") : preview.selected ? $("recorded-webcam") : null;
  const matte = live ? camera.matte : preview.selected?.matte;
  const keyed = matte?.type === "chroma_key";
  $("camera-frame").className = "camera-frame " + camera.corner + (keyed ? " transparent" : "");
  $("camera-frame").style.width = ((config.recording?.webcam_width_fraction || .2) * 100) + "%";
  $("camera-frame").hidden = !source;
  overlay.show(source, matte, Boolean(live));
  const capture = live ? camera.capture : preview.selected || camera.capture;
  $("camera-state").textContent = !camera.enabled ? "Off - audio only" :
    capture?.width ? (live ? "Live: " : "Recorded: ") + capture.width + " x " + capture.height
      + (capture.frame_rate ? " / " + Math.round(capture.frame_rate) + " fps" : "")
      + (capture.device_label ? " / " + capture.device_label : "") + (keyed ? " / transparent" : "") :
      "NVIDIA Broadcast / maximum resolution";
}

function update(wallTime = performance.now()) {
  const naturalRecording = recorder.active && recorder.natural;
  const now = naturalRecording ? recorder.currentTime : speechTake ? preview.audio.currentTime : video.currentTime;
  let spoken = null;
  if (naturalRecording) {
    spoken = follower.position();
    currentCue = config.cues.find(cue => cue.key === spoken.cue.key);
    if (!recorder.paused) director.update(follower.read);
    if (!(currentCue.key in speechTake.cue_times)) speechTake.cue_times[currentCue.key] = now;
  } else if (speechTake) {
    const index = spokenRead(now);
    const cue = follower.cues.find(item => index < item.stop) || follower.cues.at(-1);
    currentCue = config.cues.find(item => item.key === cue.key);
    spoken = {read: Math.max(0, Math.min(cue.words.length, index - cue.first))};
    const source = spokenSource(now);
    if (Math.abs(video.currentTime - source) > .12) video.currentTime = source;
    const segment = speechTake.segments.find(part => part.start <= now && now < part.end);
    const moving = segment && segment.source_end > segment.source_start;
    if (moving && !preview.audio.paused) {
      video.playbackRate = Math.max(.0625, Math.min(16, (segment.source_end - segment.source_start) / (segment.end - segment.start)));
      if (video.paused) video.play().catch(() => {});
    } else video.pause();
  } else currentCue = config.cues.find(cue => cue.start <= now && now < cue.end) || config.cues.at(-1);
  if (lastCue !== currentCue.key) {
    lastCue = currentCue.key; $("cue-title").textContent = currentCue.title;
    const reference = config.presentation?.reference_cues?.[currentCue.key];
    $("reference-link").hidden = !reference || !config.links[reference];
    $("reference-link").href = reference ? config.links[reference] : "#";
    $("direction").textContent = currentCue.direction; const index = config.cues.indexOf(currentCue);
    prompter.setCue(currentCue, config.cues[index - 1], config.cues[index + 1]);
    document.querySelectorAll("#chapters button").forEach(button => button.classList.toggle("active", button.dataset.key === currentCue.key));
  }
  const total = speechTake ? timeline?.duration || now : config.duration;
  $("clock").textContent = stamp(now) + (speechTake ? " / your pace" : " / " + stamp(total));
  $("seek").max = total; $("seek").value = now;
  $("pace-label").textContent = spoken ? "SPOKEN SCRIPT PROGRESS" : "ESTIMATED READING PACE";
  prompter.update(now, wallTime, spoken?.read ?? null);
  preview.update(camera.clips, now, speechTake ? !preview.audio.paused : !video.paused, recorder.active, camera.enabled);
  cameraLayout(); controls();
  $("mode").textContent = recorder.active ? ((recorder.natural ? recorder.paused : video.paused) ? "RECORDING PAUSED" : "LIVE RECORDING") : timeline ? "TAKE PREVIEW" : "ANIMATION PREVIEW";
  $("mode").classList.toggle("live", recorder.active && !(recorder.natural ? recorder.paused : video.paused));
}
startFrames(wallTime => {
  if (wallTime - lastUI >= 50) {lastUI = wallTime; update(wallTime);}
}, wallTime => overlay.render(wallTime), error => {
  if (performance.now() - lastFrameError < 5000) return;
  lastFrameError = performance.now();
  frameErrors.push({time:recorder.currentTime, message:String(error.message || error).slice(0,300)});
  if (frameErrors.length > 40) frameErrors.shift();
  status("Preview recovered from an error: " + error.message + ". Recording controls remain available.", true);
});
if (config.studio_plan_path) {
  planPicker = await mountPlanPicker($("plan-picker"), {current:config.studio_plan_path});
}
function pause() {clearTimeout(autoStop); autoStop = null; if (recorder.natural) {director.pause(); follower.confirmed = follower.read; liveRecognizer?.stop();} recorder.pause(); preview.pause(); update();}
function preparePreview() {
  blob = new Blob([timeline.wav()], {type: "audio/wav"}); preview.setAudio(blob);
  if (listenURL) URL.revokeObjectURL(listenURL);
  listenURL = URL.createObjectURL(blob); $("listen").src = listenURL;
  $("download").href = listenURL; $("download").download = "Narration" + config.episode.replaceAll(".", "_") + ".wav";
}
async function stop() {
  status("Finishing audio and webcam segments...");
  let error;
  clearTimeout(autoStop); autoStop = null;
  if (recorder.natural) {
    status("Finishing the one-second speech grace period…");
    await new Promise(resolve => setTimeout(resolve, 1000));
    liveRecognizer?.stop(); speechTake.segments = director.finish();
    speechTake.events = director.events.map(event => ({...event}));
    speechTake.words = speechMarkers.map(marker => ({...marker}));
  }
  try {await recorder.stop();} catch (failure) {error = failure;}
  if (recorder.natural && speechTake.segments.length) {
    speechTake.segments[0].start = 0;
    speechTake.segments.at(-1).end = timeline.duration;
  }
  await cleanup.sync("retain", {take:savedTakeId, settled:true});
  preparePreview(); if (speechTake) preview.audio.currentTime = timeline.duration; refreshStats();
  status(error ? error.message + " The captured audio is preserved; turn webcam off to save audio only."
    : "Take stopped. Preview from start plays the film, your voice and recorded webcam. Continue resumes recording at the playhead.", Boolean(error));
}
async function start(reuse) {
  const resumeAt = speechTake ? preview.audio.currentTime : video.currentTime;
  cameraMonitoring = false;
  pause(); $("listen").pause(); preview.pause();
  await camera.settle();
  const natural = reuse ? Boolean(speechTake) : naturalMode();
  const position = reuse ? natural ? Math.min(resumeAt, timeline.duration) : continuationPosition(video.currentTime, timeline) : 0;
  if (position === null) throw new Error("This take is complete. Choose a chapter to record it again.");
  const previous = {timeline, speechTake:speechTake ? structuredClone(speechTake) : null,
    blob, savedTake, savedTakeId, clips:camera.clips.map(clip => ({...clip})),
    duration:timeline?.duration, audioTime:resumeAt};
  // Keep only the portion that will be truncated for rollback if device setup fails.
  const first = natural && reuse ? Math.round(position * timeline.sampleRate) : null;
  if (first !== null && position < timeline.duration) {
    previous.samples = timeline.samples.slice(first); previous.covered = timeline.covered.slice(first);
  }
  preview.setAudio(null); cleanup.rotate();
  try {
    if (!reuse) {
      await camera.reset(); timeline = new Timeline(natural ? 30 : config.duration, 48000); speechTake = null;
    }
    if (natural) {
      startNaturalState(position);
      if (reuse && position < timeline.duration) {
        await camera.clear(position, timeline.duration); timeline.resize(Math.max(.01, position));
      }
    }
    blob = null; savedTake = false; progressAt = performance.now();
    await recorder.start(timeline, position, {natural});
  } catch (error) {
    await camera.reset(); camera.clips = previous.clips; timeline = previous.timeline;
    if (previous.samples) {
      timeline.resize(previous.duration);
      for (let i = 0; i < previous.samples.length; i++) timeline.setSample(first + i, previous.samples[i], previous.covered[i]);
    }
    speechTake = previous.speechTake; blob = previous.blob;
    savedTake = previous.savedTake; savedTakeId = previous.savedTakeId;
    await cleanup.sync("retain", {take:savedTakeId, settled:true});
    if (timeline) {preparePreview(); if (speechTake) preview.audio.currentTime = previous.audioTime;}
    refreshStats(); throw error;
  }
  savedTakeId = null;
  if (natural) {if (reuse && director.suspended) director.resume(); else director.update(follower.read); startSpeech();}
  await cleanup.sync(reuse ? "retake" : "fresh", {supersedes:previous.savedTakeId});
  status(natural ? "Speak naturally. Recognition moves the text and animation. Space pauses capture; Next sentence is the manual fallback." : "Recording at " + stamp(position) + ". Space pauses/resumes capture. Stop enables take preview and saving.");
}
$("record").onclick = safe(() => task(async () => {if (recorder.active) await stop(); else await start(false);}));
$("continue").onclick = safe(() => task(async () => {if (timeline && !recorder.active) await start(true);}));
$("play").onclick = safe(async () => {
  if (busy) return;
  if (recorder.active && recorder.natural) {
    if (recorder.paused) {await recorder.resume(); director.resume(); startSpeech();} else pause();
    update(); return;
  }
  if (speechTake && !recorder.active) {
    if (preview.audio.paused) {if (preview.audio.currentTime >= timeline.duration - .02) preview.audio.currentTime = 0; await preview.audio.play();}
    else pause();
    update(); return;
  }
  if (video.paused) { $("listen").pause(); preview.update(camera.clips, video.currentTime, true, recorder.active, camera.enabled); await video.play();}
  else pause();
  update();
});
$("preview-start").onclick = safe(async () => {
  if (!timeline || recorder.active || busy) return;
  pause(); $("listen").pause(); if (speechTake) {preview.audio.currentTime = 0; await preview.audio.play(); update(); return;} video.currentTime = 0;
  preview.update(camera.clips, 0, true, false, camera.enabled); await video.play(); update();
});
$("listen").addEventListener("play", () => {if (!recorder.active) pause();});
for (const name of ["playing", "pause", "seeked", "loadedmetadata"]) video.addEventListener(name, () => update());
video.addEventListener("ended", safe(async () => {if (recorder.natural || speechTake) return; if (recorder.active) await task(stop); else {preview.pause(); update();}}));
video.addEventListener("waiting", () => {if (recorder.natural || speechTake) return; preview.pause(); if (recorder.active) status("Playback is buffering; capture resumes with the film.");});
video.addEventListener("ratechange", () => {if (!recorder.natural && !speechTake && video.playbackRate !== 1) video.playbackRate = 1;});
$("seek").addEventListener("input", () => {const time = Number($("seek").value); pause(); if (speechTake) preview.audio.currentTime = time; else video.currentTime = time; update();});
document.addEventListener("keydown", event => {
  if (event.code === "Space" && !event.target.closest("button,input,textarea,select,audio,a,[contenteditable]")) {
    event.preventDefault(); $("play").click();
  }
});
$("camera-enabled").onchange = safe(() => task(async () => {
  const wasPlaying = recorder.active && recorder.natural ? !recorder.paused : !video.paused; pause();
  camera.enabled = $("camera-enabled").checked; savedTake = false;
  if (camera.enabled && recorder.active) {
    try {await camera.acquire();} catch (error) {camera.enabled = false; $("camera-enabled").checked = false; throw error;}
  } else if (!camera.enabled) {cameraMonitoring = false; await camera.release();}
  if (wasPlaying) {if (recorder.active && recorder.natural) {await recorder.resume(); director.resume(); startSpeech();} else await video.play();}
}));
$("camera-refresh").onclick = safe(() => task(() => camera.refreshDevices()));
$("camera-device").onchange = safe(() => task(async () => {
  pause(); const wasMonitoring = cameraMonitoring;
  await camera.release(); camera.deviceId = $("camera-device").value;
  if (wasMonitoring) await camera.acquire();
  savedTake = false;
}));
$("camera-test").onclick = safe(() => task(async () => {
  pause();
  if (cameraMonitoring) {cameraMonitoring = false; await camera.release();}
  else {
    await camera.acquire(); cameraMonitoring = true;
    status("Camera test only; no audio or video is being recorded. Use Broadcast Replace with the matching PNG.");
  }
}));
$("camera-background").onchange = () => {
  if (busy || recorder.active) return;
  const mode = $("camera-background").value;
  camera.matte = mode === "opaque" ? {type: "opaque"} : {...GREEN_MATTE, color: mode === "blue" ? "#0000ff" : "#00ff00"};
  for (const clip of camera.clips) {
    if (clip.matte?.type === "chroma_key") clip.matte = {...clip.matte, similarity: camera.matte.similarity ?? .12,
      blend: camera.matte.blend ?? .08, spill: camera.matte.spill ?? .5};
  }
  savedTake = false; update();
  status("Background mode set for new recordings. Existing segments retain their recorded replacement color.");
};
for (const field of ["similarity", "blend", "spill"]) {
  $("matte-" + field).oninput = () => {
    if (busy || recorder.active || camera.matte.type === "opaque") return;
    camera.matte = {...camera.matte, [field]: Number($("matte-" + field).value)};
    for (const clip of camera.clips) if (clip.matte?.type === "chroma_key") clip.matte = {...clip.matte, [field]: camera.matte[field]};
    savedTake = false; update();
  };
}
$("camera-corner").onchange = () => {camera.corner = $("camera-corner").value; savedTake = false; update();};
for (const cue of config.cues) {
  const button = document.createElement("button"); button.dataset.key = cue.key;
  button.textContent = stamp(cue.start) + "  " + cue.title;
  button.onclick = () => {
    if (busy || (recorder.active && recorder.natural)) return; pause();
    if (speechTake && cue.key in speechTake.cue_times) preview.audio.currentTime = speechTake.cue_times[cue.key];
    else if (!speechTake) video.currentTime = cue.start;
    else {status("This chapter has not been narrated in this take."); return;}
    update();
  };
  $("chapters").append(button);
}
for (const [word, hint] of Object.entries(config.pronunciation)) {
  const term = document.createElement("dt"), detail = document.createElement("dd");
  term.textContent = word; detail.textContent = hint; $("pronunciation").append(term, detail);
}
$("replace").onclick = safe(() => task(async () => {
  if (!timeline || (recorder.active && recorder.natural)) return;
  if (speechTake) {
    pause(); preview.audio.currentTime = speechTake.cue_times[currentCue.key] ?? 0;
    await start(true); status("Rerecording from this chapter; preceding chapters are preserved."); return;
  }
  pause(); $("listen").pause(); preview.setAudio(null);
  if (recorder.active) await recorder.flush();
  const startTime = currentCue.start, endTime = currentCue.end;
  const first = Math.round(startTime * timeline.sampleRate), last = Math.round(endTime * timeline.sampleRate);
  const oldSamples = timeline.samples.slice(first, last), oldCoverage = timeline.covered.slice(first, last);
  await camera.settle();
  const oldClips = camera.clips.map(clip => ({...clip}));
  await camera.clear(startTime, endTime); timeline.clear(startTime, endTime);
  const previousTake = savedTakeId, previouslySaved = savedTake;
  cleanup.rotate();
  video.currentTime = startTime; blob = null; savedTake = false;
  try {
    if (recorder.active) await video.play(); else await recorder.start(timeline, startTime);
  } catch (error) {
    for (let i = 0; i < oldSamples.length; i++) timeline.setSample(first + i, oldSamples[i], oldCoverage[i]);
    timeline.gapCache = null; camera.clips = oldClips; savedTake = previouslySaved;
    await cleanup.sync("retain", {take:previousTake, settled:true});
    preparePreview(); throw error;
  }
  savedTakeId = null;
  await cleanup.sync("retake", {supersedes:previousTake});
  refreshStats(); status("Rerecording " + currentCue.title + ". Other chapters are preserved.");
}));
$("load-button").onclick = () => {if (!recorder.active && !busy) $("load").click();};
$("load").onchange = safe(() => task(async () => {
  pause(); status("Loading saved audio and camera segments...");
  const files = [...$("load").files], wav = files.find(file => file.name.endsWith(".wav"));
  const manifest = files.find(file => file.name.endsWith(".json"));
  if (!wav || !manifest) throw new Error("Select the saved WAV and its matching JSON session.");
  const metadata = JSON.parse(await manifest.text());
  const oldPlan = metadata.plan_sha256 === config.plan_sha256 ? config :
    config.revisions?.find(revision => revision.plan_sha256 === metadata.plan_sha256);
  if (!oldPlan) throw new Error("That take belongs to an unknown script revision.");
  const buffer = await wav.arrayBuffer(), digest = await crypto.subtle.digest("SHA-256", buffer);
  const hash = [...new Uint8Array(digest)].map(value => value.toString(16).padStart(2, "0")).join("");
  if (hash !== metadata.audio_sha256) throw new Error("The WAV does not match the saved session.");
  const original = Timeline.fromWav(buffer, metadata.duration || oldPlan.duration, metadata.gaps || []);
  const loadedTiming = metadata.timing?.mode === "speech" ? structuredClone(metadata.timing) : null;
  if (loadedTiming && oldPlan !== config) throw new Error("Natural takes require their original script revision.");
  if (original.sampleRate !== 48000) throw new Error("Choose a 48 kHz studio take.");
  let clips = (metadata.camera?.clips || []).map(clip => ({...clip})), message = "Take loaded. Preview it or continue recording immediately.";
  if (oldPlan !== config) {
    const migrated = migrateTake(original, clips, oldPlan.cues, config.cues, config.duration);
    timeline = migrated.timeline; clips = migrated.clips;
    message = "Imported " + migrated.kept.length + " unchanged chapters. New or rewritten chapters are empty; record them before exporting.";
  } else timeline = original;
  speechTake = loadedTiming;
  if (speechTake) $("whisper-align").checked = Boolean(speechTake.align_with_whisper);
  await camera.reset(); camera.clips = clips;
  camera.enabled = metadata.camera?.enabled ?? camera.enabled; camera.corner = metadata.camera?.corner || camera.corner;
  cameraMonitoring = false; await camera.release();
  camera.capture = metadata.camera?.capture || null;
  camera.matte = normalizeMatte(metadata.camera?.matte || config.recording?.webcam_matte);
  camera.deviceId = metadata.camera?.device_id || "";
  await camera.refreshDevices();
  matteControls();
  $("camera-enabled").checked = camera.enabled; $("camera-corner").value = camera.corner;
  savedTakeId = null;
  if (oldPlan === config) {
    const response = await fetch(studioURL("/delivery/resolve"), {method: "POST",
      headers: {"X-Studio-Token": config.token, "Content-Type": "application/json"},
      body: JSON.stringify({audio_sha256: hash, camera: metadata.camera || {}})});
    const result = await response.json(); if (!response.ok) throw new Error(result.error);
    savedTakeId = result.take;
  }
  await cleanup.sync("retain", {take:savedTakeId, settled:true});
  savedTake = Boolean(savedTakeId); video.currentTime = 0; preparePreview(); refreshStats();
  status(message + (savedTakeId ? " Prepare YouTube package opens the publishing window." : " Save WAV + session to register this take for export."));
}));
$("save").onclick = safe(() => task(async () => {
  if (recorder.active || !blob) return;
  await camera.settle();
  const headers = {"X-Studio-Token": config.token};
  const upload = await fetch(studioURL("/take"), {method: "POST", headers, body: blob});
  const saved = await upload.json(); if (!upload.ok) throw new Error(saved.error);
  const session = {take: saved.take,
    ...(cleanup.enabled ? {recording_cleanup:cleanup.payload("save", {settled:true})} : {}),
    ...timeline.statistics(), sample_rate: 48000, duration: timeline.duration,
    ...(speechTake ? {timing: {...speechTake, align_with_whisper: $("whisper-align").checked}} : {}),
    diagnostics: {speech:liveRecognizer?.snapshot?.() || {provider:$("narration-mode").value}, preview_errors:frameErrors.map(item=>({...item}))},
    plan_sha256: config.plan_sha256, plan_cues: config.cues, camera: camera.manifest(),
    spans: recorder.spans.map(span => ({media_start: span.mediaStart, media_end: span.mediaEnd}))};
  const response = await fetch(studioURL("/manifest"), {method: "POST",
    headers: {...headers, "Content-Type": "application/json"}, body: JSON.stringify(session)});
  const manifest = await response.json(); if (!response.ok) throw new Error(manifest.error);
  savedTake = true; savedTakeId = saved.take;
  await cleanup.sync("retain", {take:savedTakeId, settled:true});
  status("Saved: " + manifest.path + ". Prepare YouTube package opens export progress and the thumbnail camera.");
}));
$("prepare-delivery").onclick = () => {
  if (!savedTake || !savedTakeId || recorder.active || busy) return;
  pause();
  const popup = window.open(studioURL("/publish/" + savedTakeId + "?token=" + encodeURIComponent(config.token)), "manimext-publish");
  if (!popup) status("Allow this studio to open the publishing window, then click Prepare YouTube package again.", true);
  else popup.focus();
};
window.studioThumbnailCamera = () => camera.stream && !recorder.active ? {stream: camera.stream, matte: camera.matte} : null;
window.addEventListener("pagehide", event => {
  liveRecognizer?.stop(); if (!event.persisted) cleanup.release();
});
window.addEventListener("beforeunload", event => {
  if (recorder.active || (timeline && !savedTake)) {event.preventDefault(); event.returnValue = "";}
});
update();
