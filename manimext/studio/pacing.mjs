export function pacing(now, cue, wordCount) {
  const percent = Math.max(0, Math.min(1, (now - cue.start) / cue.duration));
  const words = percent * wordCount;
  return {percent, read: Math.floor(words), partial: words - Math.floor(words)};
}

// Layout is measured only when text wraps. Keep the active line in row two,
// with its successor already visible in row three before it becomes active.
export class Prompter {
  constructor(element, fill, bar, clock, follow) {
    Object.assign(this, {element, fill, bar, clock, follow});
    this.words = []; this.read = -1; this.positions = null; this.target = 0;
    const invalidate = () => {this.positions = null;};
    if (globalThis.ResizeObserver) new ResizeObserver(invalidate).observe(element);
    globalThis.addEventListener?.("resize", invalidate);
  }
  setCue(cue, previousCue, nextCue) {
    if (this.cue?.key === cue.key) return;
    this.cue = cue; this.read = -1; this.positions = null;
    const nodes = [];
    this.leadingWord = null;
    if (previousCue) {
      const previous = document.createElement("span"); previous.className = "past-cue read";
      const [first, ...rest] = previousCue.narration.split(/\s+/);
      this.leadingWord = document.createElement("span"); this.leadingWord.textContent = first;
      previous.append(this.leadingWord, document.createTextNode(" " + rest.join(" ")));
      nodes.push(previous);
    }
    this.words = cue.narration.split(/\s+/).map(word => {
      const span = document.createElement("span"); span.textContent = word;
      nodes.push(span, document.createTextNode(" ")); return span;
    });
    if (nextCue) {
      const next = document.createElement("span"); next.className = "next-cue";
      next.textContent = nextCue.narration; nodes.push(next);
    }
    this.element.replaceChildren(...nodes); this.element.scrollTop = 0; this.target = 0;
  }
  measure() {
    const origin = this.element.getBoundingClientRect?.().top ?? 0;
    this.positions = this.words.map(word => word.getBoundingClientRect
      ? word.getBoundingClientRect().top - origin + this.element.scrollTop : word.offsetTop);
    this.baseline = this.leadingWord
      ? this.leadingWord.getBoundingClientRect().top - origin + this.element.scrollTop : this.positions[0];
    this.lines = []; this.wordLines = [];
    this.positions.forEach((top, index) => {
      if (top !== this.lines.at(-1)?.top) this.lines.push({top, first: index});
      this.wordLines.push(this.lines.length - 1);
    });
    this.lineHeight = globalThis.getComputedStyle ? parseFloat(getComputedStyle(this.element).lineHeight)
      : this.lines.length > 1 ? this.lines[1].top - this.lines[0].top : this.element.clientHeight / 3;
    this.maxScroll = Math.max(0, this.element.scrollHeight - this.element.clientHeight);
  }
  update(now, _wallTime, spokenRead = null) {
    const state = spokenRead === null ? pacing(now, this.cue, this.words.length)
      : {percent: Math.min(1, spokenRead / Math.max(1, this.words.length)), read: spokenRead, partial: 0};
    this.fill.style.transform = "scaleX(" + state.percent + ")";
    const percent = Math.round(100 * state.percent);
    if (percent !== this.percent) {this.bar.setAttribute("aria-valuenow", percent); this.percent = percent;}
    const clock = spokenRead === null ? Math.min(this.cue.duration, Math.max(0, now - this.cue.start)).toFixed(1)
      + "s / " + this.cue.duration + "s | " + percent + "%"
      : Math.min(spokenRead, this.words.length) + " / " + this.words.length + " words | " + percent + "%";
    if (clock !== this.clock.textContent) this.clock.textContent = clock;
    if (state.read !== this.read) {
      const first = Math.max(0, Math.min(this.read, state.read)), last = Math.max(this.read, state.read);
      for (let i = first; i <= last && i < this.words.length; i++) {
        this.words[i].className = i < state.read ? "read" : i === state.read ? "reading" : "";
      }
      this.read = state.read;
    }
    if (this.words[state.read]) this.words[state.read].style.setProperty("--read-percent", (state.partial * 100).toFixed(1) + "%");
    if (!this.positions) this.measure();
    if (!this.follow.checked) return;
    const index = this.wordLines[Math.min(state.read, this.words.length - 1)] ?? 0;
    const line = this.lines[index];
    const centered = top => Math.min(this.maxScroll, Math.max(0, top - this.baseline - this.lineHeight));
    this.target = centered(line.top);
    // No trailing spring: seeking, pausing and line boundaries settle immediately.
    this.element.scrollTop = this.target;
  }
}


// A failed layout or webcam frame must not kill the next animation-frame callback.
export function startFrames(update, render, report, request = callback => requestAnimationFrame(callback)) {
  const frame = wallTime => {
    request(frame);
    for (const action of [update, render]) {
      try {action(wallTime);} catch (error) {try {report(error);} catch {}}
    }
  };
  request(frame);
}
