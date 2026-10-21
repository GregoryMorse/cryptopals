// Match recognition to the known script locally; audio remains the recording clock.
const digits = {zero:"0", one:"1", two:"2", three:"3", four:"4", five:"5", six:"6", seven:"7", eight:"8", nine:"9"};
function tokensWithOffsets(text) {
  const pattern = /\b(?:exclusive[ -]+or|(?:ex|x)[ -]+or|(?:c|see)[ -]+sharp|base[ -]+sixty[ -]+four|lean[ -]+(?:four|4))\b|c#|[a-z0-9]+(?:'[a-z]+)?/g;
  const tokens = [];
  for (const match of text.toLowerCase().replaceAll("’", "'").matchAll(pattern)) {
    let token = match[0].replace(/^(?:exclusive|ex|x)[ -]+or$/, "xor")
      .replace(/^(?:(?:c|see)[ -]+sharp|c#)$/, "csharp")
      .replace(/^base[ -]+sixty[ -]+four$/, "base64").replace(/^lean[ -]+(?:four|4)$/, "lean4");
    token = digits[token] ?? token;
    const pieces = /^[01]{3,}$/.test(token) ? [...token] : [token];
    for (const piece of pieces) tokens.push({token:piece, end:match.index + match[0].length});
  }
  return tokens;
}
export function normalizedWords(text) {return tokensWithOffsets(text).map(item=>item.token);}
export function scriptLayout(cues) {
  let first = 0;
  return cues.map(cue => {
    const words = cue.narration.trim().split(/\s+/), text = words.join(" ");
    const ends = []; let offset = 0;
    for (const word of words) {offset += word.length; ends.push(offset); offset++;}
    const tokens = [], owners = [];
    for (const item of tokensWithOffsets(text)) {
      tokens.push(item.token); owners.push(first + ends.findIndex(end=>end >= item.end));
    }
    const item = {...cue, words, tokens, owners, first, stop:first + words.length};
    first = item.stop; return item;
  });
}
export class ScriptFollower {
  constructor(cues) {
    this.cues = scriptLayout(cues);
    this.tokens = this.cues.flatMap(cue => cue.tokens);
    this.owners = this.cues.flatMap(cue => cue.owners);
    this.total = this.cues.at(-1).stop;
    this.reset();
  }
  reset(read = 0) {this.read = read; this.confirmed = read; this.utterance = null; this.base = read;}
  match(text, id, final = false) {
    if (id !== this.utterance) {this.utterance = id; this.base = this.confirmed;}
    const entire = normalizedWords(text), heard = entire.slice(-80);
    const skipped = entire.length - heard.length;
    if (!heard.length) return this.read;
    const anchor = Math.max(0, this.base - 6, this.read - heard.length - 8, this.base + skipped - 12);
    const index = this.owners.findIndex(owner => owner >= anchor);
    const near = index < 0 ? this.tokens.length : index;
    const expected = this.tokens.slice(near, near + Math.min(140, heard.length + 45));
    let previous = new Float32Array(expected.length + 1), previousHits = new Uint16Array(expected.length + 1);
    let best = {score: 0, hits: 0, end: 0};
    for (let i = 1; i <= heard.length; i++) {
      const row = new Float32Array(expected.length + 1), hits = new Uint16Array(expected.length + 1);
      for (let j = 1; j <= expected.length; j++) {
        const equal = heard[i - 1] === expected[j - 1];
        const diagonal = previous[j - 1] + (equal ? 3 : -2);
        const skipHeard = previous[j] - 1.4, skipScript = row[j - 1] - 1.4;
        const score = Math.max(0, diagonal, skipHeard, skipScript);
        row[j] = score;
        hits[j] = score === 0 ? 0 : score === diagonal ? previousHits[j - 1] + Number(equal)
          : score === skipHeard ? previousHits[j] : hits[j - 1];
        if (equal && (score > best.score || (score === best.score && j < best.end))) {
          best = {score, hits: hits[j], end: j};
        }
      }
      previous = row; previousHits = hits;
    }
    const candidate = best.end ? this.owners[near + best.end - 1] + 1 : this.confirmed;
    const sufficient = best.hits >= 2 || (best.hits === 1 && candidate <= this.base + 2);
    const spokenLength = Math.max(entire.length, text.trim().split(/\s+/).length);
    const plausible = candidate <= Math.max(this.read + heard.length + 14, this.base + spokenLength * 1.3 + 14);
    const strongJump = candidate - this.read <= 40 || best.hits >= 8;
    if (sufficient && strongJump && plausible && candidate >= this.confirmed) {
      this.read = Math.min(this.total, Math.max(this.read, candidate));
      if (final) this.confirmed = this.read;
    }
    return this.read;
  }
  commit() {this.confirmed = this.read; this.utterance = null; this.base = this.read;}
  advance() {
    if (this.read >= this.total) return this.total;
    const cue = this.cues.find(item => this.read < item.stop) || this.cues.at(-1);
    const local = Math.max(0, this.read - cue.first);
    let stop = local;
    do {stop++;} while (stop < cue.words.length && !/[.!?]["')]*$/.test(cue.words[stop - 1]));
    this.read = this.confirmed = cue.first + stop;
    this.utterance = null; return this.read;
  }
  position() {
    const cue = this.cues.find(item => this.read < item.stop) || this.cues.at(-1);
    return {cue, read: Math.max(0, Math.min(cue.words.length, this.read - cue.first)),
      total: this.total, complete: this.read >= this.total};
  }
}
export class BrowserSpeech {
  constructor(onWords, report, clock = () => 0, options = {}) {
    Object.assign(this, {onWords, report, clock});
    this.onState = options.onState || (() => {});
    this.onBoundary = options.onBoundary || (() => {});
    this.hasVoice = options.hasVoice || (() => false);
    this.now = options.now || (() => performance.now());
    this.timers = options.timers || globalThis;
    this.wanted = false; this.session = 0; this.failures = 0; this.history = [];
    this.state = "ready"; this.lastResultAt = null; this.resultCount = 0;
  }
  static supported() {return Boolean(globalThis.SpeechRecognition || globalThis.webkitSpeechRecognition);}
  notify(state, reason = "") {
    this.state = state; this.reason = reason;
    this.history.push({time:this.clock(), state, reason});
    if (this.history.length > 160) this.history.shift();
    this.onState({state, reason, session:this.session});
  }
  snapshot() {
    return {state:this.state, reason:this.reason, sessions:this.session, results:this.resultCount,
      retries:this.failures, history:this.history.map(item=>({...item}))};
  }
  release() {
    const recognition = this.recognition; this.recognition = null;
    try {recognition?.abort();} catch {}
  }
  clearTimers() {
    this.timers.clearTimeout(this.timer); this.timers.clearInterval(this.watchdog);
    this.timer = this.watchdog = null;
  }
  start() {
    if (this.wanted) return;
    const Recognition = globalThis.SpeechRecognition || globalThis.webkitSpeechRecognition;
    if (!Recognition) throw new Error("Browser speech recognition is unavailable. Use Chrome or advance sentences manually.");
    this.Recognition = Recognition; this.wanted = true; this.failures = 0;
    this.watchdog = this.timers.setInterval(() => this.checkHealth(), 1000);
    this.watchdog?.unref?.();
    this.connect();
  }
  connect() {
    if (!this.wanted) return;
    this.started = false; this.connectedAt = this.now(); this.lastResultAt = this.connectedAt;
    const recognition = new this.Recognition(), session = ++this.session, finalized = new Set();
    this.recognition = recognition;
    const current = () => this.wanted && recognition === this.recognition;
    recognition.lang = "en-US"; recognition.continuous = true; recognition.interimResults = true;
    this.notify("starting");
    recognition.onstart = () => {if (current()) {this.started = true; this.notify("listening");}};
    recognition.onresult = event => {
      if (!current()) return;
      this.lastResultAt = this.now(); this.failures = 0;
      for (let index = event.resultIndex; index < event.results.length; index++) {
        const result = event.results[index];
        if (finalized.has(index)) continue;
        this.resultCount++;
        this.onWords(result[0].transcript, session + ":" + index, result.isFinal, this.clock());
        if (result.isFinal) finalized.add(index);
      }
      this.notify("tracking");
    };
    recognition.onerror = event => {
      if (!current()) return;
      if (["not-allowed", "service-not-allowed", "language-not-supported"].includes(event.error)) {
        this.wanted = false; this.release(); this.clearTimers(); this.onBoundary();
        this.notify("blocked", event.error);
        this.report("Speech tracking unavailable (" + event.error + "). Recording continues; use Next sentence.", true);
      } else this.retry(event.error, !["no-speech", "aborted"].includes(event.error));
    };
    recognition.onend = () => {if (current()) this.retry("browser disconnected", false);};
    try {recognition.start();} catch (error) {this.retry(error.name || "start failed", true);}
  }
  retry(reason, failure) {
    if (!this.wanted) return;
    if (failure) this.failures++;
    this.release(); this.onBoundary();
    if (this.failures > 6) {
      this.wanted = false; this.clearTimers(); this.notify("blocked", reason);
      this.report("Speech tracking could not reconnect. Recording continues; use Restart speech tracking or Next sentence.", true);
      return;
    }
    this.notify("recovering", reason);
    const delay = failure ? Math.min(8000, 500 * 2 ** (this.failures - 1)) : 250;
    this.timers.clearTimeout(this.timer);
    this.timer = this.timers.setTimeout(() => {this.timer = null; this.connect();}, delay);
    this.timer?.unref?.();
  }
  checkHealth() {
    if (!this.wanted || this.timer !== null && this.timer !== undefined || !this.recognition) return;
    const now = this.now();
    if (!this.started && now - this.connectedAt > 8000) this.retry("start timed out", true);
    else if (this.started && this.hasVoice() && now - this.lastResultAt > 12000) this.retry("no results while microphone is active", true);
  }
  stop() {
    const wasWanted = this.wanted;
    this.wanted = false; this.clearTimers(); this.release();
    if (wasWanted) this.notify("stopped");
  }
  restart() {this.stop(); this.onBoundary(); this.start();}
}

export class VisualDirector {
  constructor(video, clock, beats) {Object.assign(this, {video, clock, beats}); this.reset();}
  reset() {this.segments = []; this.events = []; this.active = null; this.lastKey = null; this.limit = null; this.suspended = null;}
  close() {
    if (!this.active) return;
    const end = this.clock();
    if (end - this.active.start > .001) {
      const sourceEnd = this.active.hold ? this.active.source_start : Math.min(this.limit ?? Infinity, this.video.currentTime);
      this.segments.push({...this.active, end, source_end: Math.max(this.active.source_start, sourceEnd)});
    }
    this.active = null;
  }
  hold() {this.close(); this.video.pause(); this.active = {start: this.clock(), source_start: this.video.currentTime, hold: true};}
  trigger(beat) {
    if (!beat || beat.key === this.lastKey) return;
    this.close(); this.lastKey = beat.key; this.video.pause();
    this.video.playbackRate = 1; this.video.currentTime = beat.source_start; this.limit = beat.source_end;
    this.events.push({key: beat.key, word: beat.word, time: this.clock()});
    this.active = {start: this.clock(), source_start: beat.source_start, hold: beat.source_end === beat.source_start};
    if (!this.active.hold) this.video.play().catch(() => this.hold());
  }
  update(read) {
    const beat = [...this.beats].reverse().find(item => item.word <= read) || this.beats[0];
    this.trigger(beat);
    if (this.active && !this.active.hold && this.video.currentTime >= this.limit - .01) {
      this.video.currentTime = this.limit; this.hold();
    }
  }
  resume() {
    const hold = this.suspended?.hold ?? true;
    this.active = {start: this.clock(), source_start: this.video.currentTime, hold};
    if (!hold) this.video.play().catch(() => this.hold());
  }
  pause() {this.suspended = this.active ? {...this.active} : null; this.close(); this.video.pause();}
  finish() {this.pause(); return this.segments.map(({hold, ...segment}) => segment);}
}

export class DeepgramSpeech {
  constructor(onWords, report, grant, clock = () => 0) {
    Object.assign(this, {onWords, report, grant, clock});
    this.wanted = false; this.queue = []; this.bytes = 0; this.serial = 0;
  }
  async start() {
    if (this.wanted) return;
    this.wanted = true; const serial = ++this.serial;
    try {
      const token = await this.grant();
      if (!this.wanted || serial !== this.serial) return;
      const query = new URLSearchParams({model: "nova-3", language: "en-US",
        encoding: "linear16", sample_rate: "48000", channels: "1", interim_results: "true",
        punctuate: "true", endpointing: "300"});
      // The permanent API key never reaches the browser.
      const socket = new WebSocket("wss://api.deepgram.com/v1/listen?" + query, ["bearer", token.access_token]);
      this.socket = socket; this.utterance = 0;
      socket.onopen = () => {
        if (!this.wanted || serial !== this.serial) {socket.close(); return;}
        for (const bytes of this.queue) socket.send(bytes);
        this.queue = []; this.bytes = 0;
        this.keepAlive = setInterval(() => {if (socket.readyState === WebSocket.OPEN) socket.send('{"type":"KeepAlive"}');}, 3000);
        this.report("Deepgram streaming connected. Speak naturally.");
      };
      socket.onmessage = event => {
        if (!this.wanted || serial !== this.serial) return;
        let result; try {result = JSON.parse(event.data);} catch {return;}
        const alternative = result.channel?.alternatives?.[0];
        if (result.type === "Results" && alternative?.transcript) {
          this.onWords(alternative.transcript, "deepgram:" + serial + ":" + this.utterance,
            Boolean(result.is_final), this.clock());
          if (result.is_final) this.utterance++;
        }
      };
      socket.onerror = () => {if (serial !== this.serial) return; this.report("Deepgram stream failed. Recording continues; use Next sentence. Stop to change speech service.", true);};
      socket.onclose = () => {if (serial !== this.serial) return; clearInterval(this.keepAlive); this.wanted = false; this.queue = []; this.bytes = 0;};
    } catch (error) {if (serial !== this.serial) return; this.wanted = false; this.queue = []; this.bytes = 0; this.report(error.message, true);}
  }
  writePCM(samples) {
    if (!this.wanted) return;
    const bytes = new ArrayBuffer(samples.length * 2), view = new DataView(bytes);
    samples.forEach((sample, index) => {
      sample = Math.max(-1, Math.min(1, sample));
      view.setInt16(index * 2, Math.round(sample * (sample < 0 ? 32768 : 32767)), true);
    });
    if (this.socket?.readyState === WebSocket.OPEN) {
      if (this.socket.bufferedAmount > 768000) {this.stop(); this.report("Speech network is behind. Recording continues; use Next sentence.", true); return;}
      this.socket.send(bytes);
    } else {
      if (this.bytes + bytes.byteLength > 768000) {this.stop(); this.report("Speech connection stalled. Recording continues; use Next sentence.", true); return;}
      this.queue.push(bytes); this.bytes += bytes.byteLength;
    }
  }
  stop() {
    this.wanted = false; this.serial++; clearInterval(this.keepAlive);
    this.queue = []; this.bytes = 0;
    if (this.socket?.readyState === WebSocket.OPEN) this.socket.send('{"type":"CloseStream"}');
    this.socket?.close();
  }
}
