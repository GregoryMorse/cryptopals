import {studioURL} from "./routing.mjs";

// A tab owns its current references; each capture generation pins pending uploads.
export class RetakeCleanup {
  constructor(config, camera, report, {request = (...args) => fetch(...args), uuid = () => crypto.randomUUID()} = {}) {
    Object.assign(this, {config, camera, report, request, uuid});
    this.owner = uuid(); this.generation = uuid(); this.queue = Promise.resolve();
    this.enabled = Boolean(config.automatic_cleanup); this.bind();
  }
  bind() {
    if (!this.enabled) return;
    this.camera.recordingId = this.owner; this.camera.recordingGeneration = this.generation;
  }
  rotate() {this.generation = this.uuid(); this.bind();}
  payload(action = "retain", {take = null, supersedes = null, settled = false} = {}) {
    return {owner:this.owner, generation:this.generation, action, take, supersedes, settled,
      clips:[...new Set(this.camera.clips.filter(clip => clip.file).map(clip => clip.file))]};
  }
  sync(action = "retain", options = {}) {
    if (!this.enabled) return Promise.resolve(null);
    const data = this.payload(action, options);
    const run = async () => {
      const response = await this.request(studioURL("/recording"), {method:"POST",
        headers:{"X-Studio-Token":this.config.token, "Content-Type":"application/json"},
        body:JSON.stringify(data)});
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || "Recording cleanup failed.");
      if (result.warnings?.length) this.report(result.warnings.join(" "), true);
      return result;
    };
    const result = this.queue.then(run);
    this.queue = result.catch(error => {this.report("Cleanup will retry: " + error.message, true); return null;});
    return this.queue;
  }
  release() {
    if (!this.enabled) return;
    this.request(studioURL("/recording"), {method:"POST", keepalive:true,
      headers:{"X-Studio-Token":this.config.token, "Content-Type":"application/json"},
      body:JSON.stringify(this.payload("release"))}).catch(() => {});
  }
}
