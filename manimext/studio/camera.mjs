import {studioURL} from "./routing.mjs";
import {normalizeMatte} from "./matte.mjs";

export function eraseClips(clips, start, end) {
  return clips.flatMap(clip => {
    const a = clip.media_start, b = clip.media_end, offset = clip.source_in || 0;
    if (b <= start || a >= end) return [clip];
    const keep = [];
    if (a < start) keep.push({...clip, media_end: start});
    if (b > end) keep.push({...clip, media_start: end, source_in: offset + end - a});
    return keep;
  });
}

export function recordingBitrate(width, height, fps = 30) {
  return Math.round(Math.max(4000000, Math.min(50000000, width * height * fps * .14)));
}

export class CameraCapture {
  constructor(video, preview, config, report) {
    Object.assign(this, {video, preview, config, report});
    this.enabled = config.recording?.webcam_default ?? true;
    this.corner = config.recording?.webcam_corner || "bottom-right";
    this.matte = normalizeMatte(config.recording?.webcam_matte);
    this.preferredDevice = config.recording?.webcam_preferred_device || "";
    this.deviceId = ""; this.devices = []; this.onDevices = () => {};
    this.clips = []; this.pending = new Set(); this.active = null;
    this.stream = null; this.failure = null; this.capture = null;
    this.segmentSeconds = config.recording?.webcam_segment_seconds || 20;
  }
  async refreshDevices() {
    this.devices = navigator.mediaDevices?.enumerateDevices ?
      (await navigator.mediaDevices.enumerateDevices()).filter(device => device.kind === "videoinput") : [];
    this.onDevices(this.devices);
    return this.devices;
  }
  chooseDevice() {
    if (this.deviceId) {
      const chosen = this.devices.find(device => device.deviceId === this.deviceId);
      if (!chosen && this.devices.length) throw new Error("The selected camera is unavailable. Refresh the camera list.");
      return this.deviceId;
    }
    if (!this.preferredDevice) return "";
    return this.devices.find(device => device.label.toLowerCase().includes(this.preferredDevice.toLowerCase()))?.deviceId || "";
  }
  async acquire() {
    if (!this.enabled || this.stream) return;
    if (!globalThis.MediaRecorder) throw new Error("This browser cannot record a webcam. Turn webcam off to record audio only.");
    const supported = navigator.mediaDevices.getSupportedConstraints?.() || {};
    const constraints = {width: {ideal: 16384}, height: {ideal: 16384}, frameRate: {ideal: 30, max: 30}};
    if (supported.resizeMode) constraints.resizeMode = {ideal: "none"};
    await this.refreshDevices();
    let chosen = this.chooseDevice();
    if (chosen) constraints.deviceId = {exact: chosen};
    this.stream = await navigator.mediaDevices.getUserMedia({video: constraints, audio: false});
    try {
      // Permission reveals labels. Never expose or record the physical fallback.
      await this.refreshDevices();
      chosen = this.chooseDevice();
      if (!this.deviceId && this.preferredDevice && !chosen) {
        throw new Error("NVIDIA Broadcast camera was not found. Start Broadcast and refresh cameras, or explicitly choose another camera.");
      }
      if (chosen && this.stream.getVideoTracks()[0].getSettings().deviceId !== chosen) {
        this.stream.getTracks().forEach(track => track.stop()); this.stream = null;
        this.stream = await navigator.mediaDevices.getUserMedia({video: {...constraints, deviceId: {exact: chosen}}, audio: false});
      }
      const track = this.stream.getVideoTracks()[0];
      const capabilities = track.getCapabilities?.() || {};
      if (capabilities.width?.max && capabilities.height?.max && track.applyConstraints) {
        const maximum = {width: {ideal: capabilities.width.max}, height: {ideal: capabilities.height.max},
          frameRate: {ideal: 30, max: 30}};
        if (capabilities.resizeMode?.includes("none")) maximum.resizeMode = {ideal: "none"};
        try { await track.applyConstraints(maximum); } catch { /* Keep the negotiated native mode. */ }
      }
      const settings = track.getSettings();
      this.capture = {width: settings.width, height: settings.height, frame_rate: settings.frameRate || 30,
        bitrate: recordingBitrate(settings.width, settings.height, settings.frameRate || 30)};
      if (track.label) this.capture.device_label = track.label;
      if (settings.deviceId) this.capture.device_id = settings.deviceId;
      this.preview.srcObject = this.stream;
      await this.preview.play(); this.preview.hidden = false;
      this.report("Camera: " + settings.width + " x " + settings.height + " at " + Math.round(settings.frameRate || 30) + " fps" + (track.label ? " / " + track.label : "") + ". Maximum available mode requested.");
    } catch (error) { await this.release(); throw error; }
  }
  start() {
    if (!this.enabled || !this.stream || this.active) return;
    const mime = ["video/webm;codecs=vp9", "video/webm;codecs=vp8", "video/webm"]
      .find(value => MediaRecorder.isTypeSupported(value));
    if (!mime) throw new Error("WebM webcam recording is unsupported. Use Chrome or Edge.");
    const recorder = new MediaRecorder(this.stream, {mimeType: mime, videoBitsPerSecond: this.capture.bitrate});
    const uploadHeaders = {"X-Studio-Token": this.config.token};
    if (this.recordingId) {
      uploadHeaders["X-Recording-Id"] = this.recordingId;
      uploadHeaders["X-Recording-Generation"] = this.recordingGeneration;
    }
    const clip = {media_start: this.video.currentTime, source_in: 0, ...this.capture, matte: {...this.matte}};
    this.clips.push(clip);
    let pieces = [], resolve;
    const done = new Promise(r => {resolve = r;}); this.pending.add(done);
    recorder.ondataavailable = event => {if (event.data.size) pieces.push(event.data);};
    recorder.onerror = event => {this.failure = event.error || new Error("Webcam recording failed.");};
    recorder.onstop = async () => {
      try {
        if (clip.media_end - clip.media_start < .05 || !pieces.length) {
          this.clips = this.clips.filter(item => item !== clip); return;
        }
        const response = await fetch(studioURL("/camera"), {method: "POST",
          headers: uploadHeaders, body: new Blob(pieces, {type: mime})});
        const result = await response.json();
        if (!response.ok) throw new Error(result.error || "Camera save failed.");
        Object.assign(clip, result);
      } catch (error) {this.failure = error; this.report(error.message, true);}
      finally {pieces = []; this.pending.delete(done); resolve();}
    };
    this.active = {recorder, clip};
    try {
      recorder.start(1000);
      this.timer = setTimeout(() => {
        this.stop();
        if (this.enabled && this.stream && !this.video.paused && !this.video.ended) {
          try {this.start();} catch (error) {this.failure = error; this.report(error.message, true);}
        }
      }, this.segmentSeconds * 1000);
    } catch (error) {
      this.active = null; this.clips.pop(); this.pending.delete(done); resolve(); throw error;
    }
  }
  stop(mediaEnd = this.video.currentTime) {
    clearTimeout(this.timer);
    if (!this.active) return null;
    const {recorder, clip} = this.active;
    clip.media_end = mediaEnd; this.active = null;
    this.clips = eraseClips(this.clips.filter(item => item !== clip), clip.media_start, clip.media_end);
    this.clips.push(clip);
    if (recorder.state !== "inactive") recorder.stop();
    return clip;
  }
  async settle() {
    this.stop(); await Promise.all([...this.pending]);
    if (this.failure && this.enabled) throw this.failure;
  }
  async release() {
    this.stop();
    if (this.stream) this.stream.getTracks().forEach(track => track.stop());
    this.stream = null; this.preview.srcObject = null; this.preview.hidden = true;
  }
  async clear(start, end) {
    await this.settle(); this.clips = eraseClips(this.clips, start, end);
  }
  async reset() {
    this.stop(); await Promise.all([...this.pending]); this.clips = []; this.failure = null;
  }
  manifest() {
    return {enabled: this.enabled, corner: this.corner, capture: this.capture, matte: {...this.matte},
      preferred_device: this.preferredDevice, device_id: this.deviceId,
      width_fraction: this.config.recording?.webcam_width_fraction || .2,
      margin_px: this.config.recording?.webcam_margin_px ?? 24,
      mirror_preview: true, clips: this.clips.filter(clip => clip.file && clip.sha256).map(clip => ({...clip}))};
  }
}
