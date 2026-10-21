import {studioURL} from "./routing.mjs";
export function clipAt(clips, time) {
  return [...clips].reverse().find(clip => clip.file && clip.media_start <= time && time < clip.media_end) || null;
}

// Animation is the clock. Recorded audio and camera follow it, including gaps.
export class TakePreview {
  constructor(film, audio, cameraVideo, frame, config) {
    Object.assign(this, {film, audio, cameraVideo, frame, config});
    this.url = null; this.selected = null; this.serial = 0; this.playing = false;
    cameraVideo.muted = true;
    cameraVideo.addEventListener("loadedmetadata", () => {
      if (this.selected) this.seekCamera(this.film.currentTime, !this.film.paused);
    });
  }
  setAudio(blob) {
    this.pause();
    if (this.url) URL.revokeObjectURL(this.url);
    this.url = blob ? URL.createObjectURL(blob) : null;
    if (this.url) this.audio.src = this.url; else this.audio.removeAttribute("src");
    this.audio.load();
  }
  pause() {this.audio.pause(); this.cameraVideo.pause(); this.playing = false;}
  seekCamera(now, playing) {
    if (!this.selected || this.cameraVideo.readyState < 1) return;
    let desired = (this.selected.source_in || 0) + now - this.selected.media_start;
    const atEnd = Number.isFinite(this.cameraVideo.duration) && desired >= this.cameraVideo.duration - .02;
    if (Number.isFinite(this.cameraVideo.duration)) desired = Math.min(desired, Math.max(0, this.cameraVideo.duration - .02));
    if (Math.abs(this.cameraVideo.currentTime - desired) > .08) this.cameraVideo.currentTime = Math.max(0, desired);
    if (playing && !atEnd && this.cameraVideo.paused) this.cameraVideo.play().catch(() => {});
    if ((!playing || atEnd) && !this.cameraVideo.paused) this.cameraVideo.pause();
  }
  update(clips, now, playing, recording, cameraEnabled) {
    if (recording) {
      this.pause(); this.cameraVideo.hidden = true; this.selected = null; return;
    }
    if (this.url) {
      if (Math.abs(this.audio.currentTime - now) > .08) this.audio.currentTime = now;
      if (playing && this.audio.paused) this.audio.play().catch(() => {});
      if (!playing && !this.audio.paused) this.audio.pause();
    }
    const clip = cameraEnabled ? clipAt(clips, now) : null;
    if (clip !== this.selected) {
      this.selected = clip; this.cameraVideo.pause();
      if (clip) {
        this.cameraVideo.src = studioURL("/takes/" + encodeURIComponent(clip.file) + "?token=" + encodeURIComponent(this.config.token));
        this.cameraVideo.load();
      }
    }
    this.cameraVideo.hidden = !clip; this.frame.hidden = !clip;
    if (clip) this.seekCamera(now, playing);
    this.playing = playing;
  }
}
