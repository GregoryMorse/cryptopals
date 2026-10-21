import {Timeline} from "./timeline.mjs";

export function continuationPosition(now, timeline) {
  if (now < timeline.duration - .02) return Math.max(0, now);
  return timeline.statistics().gaps.find(gap => gap.end > gap.start)?.start ?? null;
}

export function migrateTake(original, clips, oldCues, newCues, duration) {
  const timeline = new Timeline(duration, original.sampleRate), camera = [], kept = [];
  for (const cue of newCues) {
    const old = oldCues.find(item => item.key === cue.key);
    if (!old || old.duration !== cue.duration ||
        old.narration.replace(/\s+/g, " ").trim() !== cue.narration.replace(/\s+/g, " ").trim()) continue;
    timeline.copyFrom(original, old.start, cue.start, cue.duration);
    kept.push(cue.key);
    for (const clip of clips) {
      const start = Math.max(old.start, clip.media_start), end = Math.min(old.end, clip.media_end);
      if (end <= start) continue;
      camera.push({...clip, media_start: cue.start + start - old.start,
        media_end: cue.start + end - old.start,
        source_in: (clip.source_in || 0) + start - clip.media_start});
    }
  }
  return {timeline, clips: camera, kept};
}
