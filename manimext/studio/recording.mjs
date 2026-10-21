import {studioURL} from "./routing.mjs";
import {eraseClips} from "./camera.mjs";

// In natural mode, microphone time owns the take. Film seeks never close capture.
export class NarrationRecorder {
  constructor(video, camera, report, onSamples = () => {}) {
    Object.assign(this, {video, camera, report, onSamples});
    this.active = false; this.spans = []; this.span = null; this.flushWaiter = null;
    const recorder = this;
    this.captureClock = {
      get currentTime() {return recorder.currentTime;},
      get paused() {return !recorder.span;},
      get ended() {return false;}
    };
    video.addEventListener("playing", () => {
      if (!this.active || this.natural || this.span) return;
      this.openSpan(video.currentTime);
    });
    for (const event of ["pause", "waiting", "ended"]) video.addEventListener(event, () => {
      if (!this.natural && !(video.ended && this.graceSeconds > 0)) this.closeSpan();
    });
    video.addEventListener("seeking", () => {if (!this.natural) this.closeSpan(true);});
  }
  get currentTime() {
    return this.span ? this.span.mediaStart + this.context.currentTime - this.span.audioStart : this.position || 0;
  }
  get paused() {return !this.span;}
  openSpan(position) {
    this.span = {audioStart: this.context.currentTime, mediaStart: position};
    this.spans.push(this.span); this.node.port.postMessage({type: "gate", enabled: true});
    try {this.camera.start();} catch (error) {this.error = error; this.pause(); this.report(error.message, true);}
  }
  closeSpan(seeking = false) {
    if (!this.span) return;
    this.span.audioEnd = this.context.currentTime;
    this.span.mediaEnd = this.natural || seeking || this.video.ended
      ? this.span.mediaStart + this.span.audioEnd - this.span.audioStart : this.video.currentTime;
    const {mediaStart, mediaEnd} = this.span;
    this.position = mediaEnd;
    this.span = null; this.node.port.postMessage({type: "gate", enabled: false});
    this.camera.stop(mediaEnd);
    if (!this.camera.enabled) this.camera.clips = eraseClips(this.camera.clips, mediaStart, mediaEnd);
  }
  pause() {this.closeSpan(); this.video.pause();}
  async resume() {
    if (!this.active) throw new Error("Start recording first.");
    await this.context.resume();
    if (this.natural) {if (!this.span) this.openSpan(this.position);}
    else await this.video.play();
  }
  flush() {
    if (!this.node) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const timeout = setTimeout(() => {this.flushWaiter = null; reject(new Error("Audio capture did not respond. Stop and save the captured portion."));}, 5000);
      this.flushWaiter = () => {clearTimeout(timeout); this.flushWaiter = null; resolve();};
      this.node.port.postMessage({type: "flush"});
    });
  }
  async start(timeline, position, {natural = false, graceSeconds = 0} = {}) {
    if (this.active) throw new Error("Recording is already active.");
    if (!navigator.mediaDevices?.getUserMedia) throw new Error("Open this studio on localhost in Chrome or Edge.");
    this.error = null; this.video.pause(); this.timeline = timeline; this.spans = []; this.span = null;
    this.natural = natural; this.graceSeconds = graceSeconds; this.position = position;
    this.camera.video = natural ? this.captureClock : this.video;
    try {
      this.mic = await navigator.mediaDevices.getUserMedia({audio: {channelCount: 1, sampleRate: 48000,
        echoCancellation: false, noiseSuppression: false, autoGainControl: false}});
      await this.camera.acquire();
      this.context = new AudioContext({sampleRate: 48000});
      if (this.context.sampleRate !== timeline.sampleRate) throw new Error("This device cannot provide 48 kHz audio.");
      await this.context.resume(); await this.context.audioWorklet.addModule(studioURL("/capture.js"));
      this.node = new AudioWorkletNode(this.context, "capture", {
        numberOfInputs: 1, numberOfOutputs: 1, outputChannelCount: [1]});
      this.source = this.context.createMediaStreamSource(this.mic);
      this.source.connect(this.node); this.node.connect(this.context.destination);
      this.node.port.onmessage = ({data}) => {
        if (data.type === "flushed") {this.flushWaiter?.(); return;}
        if (this.natural) timeline.ensureCapacity(this.currentTime + data.samples.length / timeline.sampleRate);
        timeline.write(data.samples, data.frame / this.context.sampleRate, this.spans);
        this.onSamples(data.samples);
      };
      this.video.muted = true; this.active = true;
      if (natural) this.openSpan(position);
      else {this.video.currentTime = position; await this.video.play();}
      if (this.error) throw this.error;
    } catch (error) {await this.dispose(); throw error;}
  }
  async dispose() {
    this.closeSpan(); this.active = false;
    this.mic?.getTracks().forEach(track => track.stop()); this.source?.disconnect(); this.node?.disconnect();
    if (this.context && this.context.state !== "closed") await this.context.close();
    await this.camera.release(); this.camera.video = this.video;
  }
  async stop() {
    this.pause();
    try {await this.flush();} finally {await this.dispose();}
    await this.camera.settle();
    if (this.natural) this.timeline.resize(Math.max(.01, this.position));
    return this.timeline;
  }
}
