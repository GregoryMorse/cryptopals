// Mic PCM only. Output stays silent, preventing a feedback loop.
class Capture extends AudioWorkletProcessor {
  constructor() {
    super();
    this.enabled = false; this.buffer = new Float32Array(2048); this.used = 0;
    this.port.onmessage = ({data}) => {
      if (data.type === "gate") {
        if (!data.enabled) this.flush();
        this.enabled = data.enabled;
      }
      if (data.type === "flush") {
        this.flush(); this.port.postMessage({type: "flushed"});
      }
    };
  }
  flush() {
    if (!this.used) return;
    const samples = this.buffer.slice(0, this.used);
    this.port.postMessage({type: "samples", frame: this.startFrame, samples}, [samples.buffer]);
    this.used = 0;
  }
  process(inputs) {
    const input = inputs[0]?.[0];
    if (!this.enabled || !input) return true;
    for (let i = 0; i < input.length; i++) {
      if (!this.used) this.startFrame = currentFrame + i;
      this.buffer[this.used++] = input[i];
      if (this.used === this.buffer.length) this.flush();
    }
    return true;
  }
}
registerProcessor("capture", Capture);
