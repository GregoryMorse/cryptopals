// Samples are anchored to film time; live meters use incremental aggregates.
export class Timeline {
  constructor(duration, sampleRate = 48000) {
    if (!(duration > 0) || !Number.isFinite(duration) || !Number.isInteger(sampleRate) || sampleRate < 1 || sampleRate > 192000) throw new Error("Invalid audio timeline.");
    this.sampleRate = sampleRate;
    this.samples = new Float32Array(Math.ceil(duration * sampleRate));
    this.covered = new Uint8Array(this.samples.length);
    this.count = 0; this.energy = 0; this.clipped = 0; this.gapCache = null;
  }
  resize(duration) {
    if (!(duration > 0) || !Number.isFinite(duration) || duration > 4 * 3600) throw new Error("Invalid take duration.");
    const length = Math.ceil(duration * this.sampleRate);
    if (length === this.samples.length) return;
    const samples = new Float32Array(length), covered = new Uint8Array(length);
    samples.set(this.samples.subarray(0, length)); covered.set(this.covered.subarray(0, length));
    if (length < this.samples.length) {
      for (let i = length; i < this.samples.length; i++) {
        this.energy -= this.samples[i] ** 2;
        this.clipped -= Number(Math.abs(this.samples[i]) >= .99); this.count -= this.covered[i];
      }
    }
    this.samples = samples; this.covered = covered; this.gapCache = null;
  }
  ensureCapacity(duration) {
    if (duration > this.duration) this.resize(Math.ceil(duration / 30) * 30);
  }
  get duration() { return this.samples.length / this.sampleRate; }
  setSample(index, value, covered = 1) {
    const old = this.samples[index];
    this.samples[index] = value;
    const actual = this.samples[index];
    this.energy += actual * actual - old * old;
    this.clipped += Number(Math.abs(actual) >= .99) - Number(Math.abs(old) >= .99);
    this.count += covered - this.covered[index];
    this.covered[index] = covered;
  }
  write(data, audioStart, spans) {
    const rate = this.sampleRate;
    for (const span of spans) {
      let first = Math.max(0, Math.ceil((span.audioStart - audioStart) * rate));
      let last = Math.min(data.length, Math.floor(((span.audioEnd ?? Infinity) - audioStart) * rate));
      let target = Math.round((span.mediaStart + audioStart + first / rate - span.audioStart) * rate);
      if (target < 0) { first -= target; target = 0; }
      last = Math.min(last, first + this.samples.length - target);
      if (last <= first || target >= this.samples.length) continue;
      for (let i = first; i < last; i++) this.setSample(target + i - first, data[i]);
      this.gapCache = null;
    }
  }
  clear(start, end) {
    const first = Math.max(0, Math.round(start * this.sampleRate));
    const last = Math.min(this.samples.length, Math.round(end * this.sampleRate));
    for (let i = first; i < last; i++) this.setSample(i, 0, 0);
    this.gapCache = null;
  }
  copyFrom(other, start, destination, duration) {
    if (other.sampleRate !== this.sampleRate) throw new Error("Sample rates differ.");
    const first = Math.round(start * this.sampleRate), target = Math.round(destination * this.sampleRate);
    const length = Math.min(Math.round(duration * this.sampleRate), other.samples.length - first, this.samples.length - target);
    for (let i = 0; i < length; i++) this.setSample(target + i, other.samples[first + i], other.covered[first + i]);
    this.gapCache = null;
  }
  metrics() {
    return {coverage_seconds: this.count / this.sampleRate, clipped_samples: this.clipped,
      rms_dbfs: 20 * Math.log10(Math.max(Math.sqrt(Math.max(0, this.energy) / Math.max(1, this.count)), 1e-10))};
  }
  statistics() {
    if (!this.gapCache) {
      const gaps = [];
      let first = -1;
      for (let i = 0; i < this.covered.length; i++) {
        if (!this.covered[i] && first < 0) first = i;
        if (this.covered[i] && first >= 0) {
          gaps.push({start: first / this.sampleRate, end: i / this.sampleRate}); first = -1;
        }
      }
      if (first >= 0) gaps.push({start: first / this.sampleRate, end: this.duration});
      this.gapCache = gaps;
    }
    return {...this.metrics(), gaps: this.gapCache.map(gap => ({...gap})),
      largest_gap_seconds: this.gapCache.reduce((largest, gap) => Math.max(largest, gap.end - gap.start), 0)};
  }
  static fromWav(buffer, duration, gaps = []) {
    const view = new DataView(buffer);
    const text = (at, length) => String.fromCharCode(...new Uint8Array(buffer, at, length));
    if (buffer.byteLength < 44 || text(0, 4) !== "RIFF" || text(8, 4) !== "WAVE" ||
        text(12, 4) !== "fmt " || text(36, 4) !== "data" ||
        view.getUint16(20, true) !== 1 || view.getUint16(22, true) !== 1 ||
        view.getUint16(34, true) !== 16) throw new Error("Choose the original studio PCM16 WAV.");
    const rate = view.getUint32(24, true);
    if (rate < 1 || rate > 192000 || buffer.byteLength !== 44 + Math.ceil(duration * rate) * 2) throw new Error("WAV duration differs from the plan.");
    const restored = new Timeline(duration, rate);
    for (let i = 0; i < restored.samples.length; i++) {
      const value = view.getInt16(44 + i * 2, true);
      restored.setSample(i, value / (value < 0 ? 32768 : 32767));
    }
    for (const gap of gaps) {
      if (!(gap.start >= 0 && gap.end <= duration && gap.end >= gap.start)) throw new Error("Invalid saved gap data.");
      restored.clear(gap.start, gap.end);
    }
    return restored;
  }
  wav() {
    const buffer = new ArrayBuffer(44 + this.samples.length * 2), view = new DataView(buffer);
    const text = (offset, value) => [...value].forEach((c, i) => view.setUint8(offset + i, c.charCodeAt(0)));
    text(0, "RIFF"); view.setUint32(4, buffer.byteLength - 8, true); text(8, "WAVE");
    text(12, "fmt "); view.setUint32(16, 16, true); view.setUint16(20, 1, true);
    view.setUint16(22, 1, true); view.setUint32(24, this.sampleRate, true);
    view.setUint32(28, this.sampleRate * 2, true); view.setUint16(32, 2, true);
    view.setUint16(34, 16, true); text(36, "data"); view.setUint32(40, this.samples.length * 2, true);
    for (let i = 0; i < this.samples.length; i++) {
      const value = Math.max(-1, Math.min(1, this.samples[i]));
      view.setInt16(44 + i * 2, Math.round(value * (value < 0 ? 32768 : 32767)), true);
    }
    return buffer;
  }
}
