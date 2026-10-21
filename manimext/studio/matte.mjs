// The same RGB distance / spill formulas are used by FFmpeg colorkey / despill.
export const GREEN_MATTE = Object.freeze({type: "chroma_key", color: "#00ff00", similarity: .12, blend: .08, spill: .5});
export function normalizeMatte(value) {
  if (!value || value.type === "opaque") return {type: "opaque"};
  if (value.type !== "chroma_key" || !["#00ff00", "#0000ff"].includes(value.color?.toLowerCase())) {
    throw new Error("Choose a green or blue Broadcast replacement background.");
  }
  const matte = {...GREEN_MATTE, ...value, color: value.color.toLowerCase()};
  for (const [key, low, high] of [["similarity", .01, .5], ["blend", 0, .5], ["spill", 0, 1]]) {
    if (!Number.isFinite(matte[key]) || matte[key] < low || matte[key] > high) throw new Error("Invalid camera " + key);
  }
  return matte;
}
export function keyPixel(r, g, b, value) {
  const matte = normalizeMatte(value);
  if (matte.type === "opaque") return [r, g, b, 255];
  const blue = matte.color === "#0000ff", key = blue ? [0, 0, 255] : [0, 255, 0];
  const distance = Math.hypot(r - key[0], g - key[1], b - key[2]) / (255 * Math.sqrt(3));
  const alpha = matte.blend > .0001 ? Math.max(0, Math.min(1, (distance - matte.similarity) / matte.blend)) :
    Number(distance > matte.similarity);
  if (blue) b -= Math.max(0, b - (r + g) / 2) * matte.spill;
  else g -= Math.max(0, g - (r + b) / 2) * matte.spill;
  return [r, g, b, Math.floor(alpha * 255)];
}
export function processPixels(pixels, value) {
  const matte = normalizeMatte(value);
  if (matte.type === "opaque") return;
  const blue = matte.color === "#0000ff", kg = blue ? 0 : 255, kb = blue ? 255 : 0;
  const divisor = 255 * Math.sqrt(3);
  for (let i = 0; i < pixels.length; i += 4) {
    const r = pixels[i], g = pixels[i + 1], b = pixels[i + 2];
    const distance = Math.hypot(r, g - kg, b - kb) / divisor;
    const alpha = matte.blend > .0001 ? Math.max(0, Math.min(1, (distance - matte.similarity) / matte.blend)) :
      Number(distance > matte.similarity);
    const channel = blue ? 2 : 1, spill = blue ? Math.max(0, b - (r + g) / 2) : Math.max(0, g - (r + b) / 2);
    pixels[i + channel] = Math.max(0, Math.floor(pixels[i + channel] - spill * matte.spill));
    pixels[i + 3] = Math.floor(alpha * 255);
  }
}
const VERTEX = `
attribute vec2 position;
varying vec2 uv;
void main() { uv = (position + 1.0) * .5; gl_Position = vec4(position, 0.0, 1.0); }
`;
const FRAGMENT = `
precision mediump float;
varying vec2 uv;
uniform sampler2D image;
uniform vec2 crop;
uniform vec3 keyColor;
uniform float keyed;
uniform float similarity;
uniform float feather;
uniform float spill;
uniform float blueKey;
uniform float mirrored;
void main() {
  vec2 point = vec2(mirrored > .5 ? 1.0 - uv.x : uv.x, 1.0 - uv.y);
  point = (point - .5) * crop + .5;
  vec3 rgb = texture2D(image, point).rgb;
  float distance = length(rgb - keyColor) / sqrt(3.0);
  float alpha = feather > .0001 ? clamp((distance - similarity) / feather, 0.0, 1.0) :
    step(similarity + .000001, distance);
  alpha = mix(1.0, alpha, keyed);
  if (blueKey > .5) rgb.b -= max(0.0, rgb.b - (rgb.r + rgb.g) * .5) * spill * keyed;
  else rgb.g -= max(0.0, rgb.g - (rgb.r + rgb.b) * .5) * spill * keyed;
  gl_FragColor = vec4(rgb, alpha);
}
`;

// Process only the small display overlay. Recording always uses the original stream.
export class CameraOverlay {
  constructor(canvas, report = () => {}) {
    this.canvas = canvas; this.report = report; this.source = null; this.signature = "";
    this.matte = {type: "opaque"}; this.mirrored = false; this.lastFrame = -Infinity;
    this.gl = canvas.getContext("webgl", {alpha: true, premultipliedAlpha: false, antialias: false});
    if (this.gl) this.initializeGPU();
    else {
      this.context = canvas.getContext("2d", {willReadFrequently: true});
      if (!this.context) throw new Error("Camera transparency preview needs canvas support.");
      this.report("GPU preview unavailable; using a smaller transparent preview. Camera recording stays at full resolution.");
    }
  }
  initializeGPU() {
    const gl = this.gl;
    const compile = (kind, source) => {
      const shader = gl.createShader(kind); gl.shaderSource(shader, source); gl.compileShader(shader);
      if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) throw new Error("Camera preview shader: " + gl.getShaderInfoLog(shader));
      return shader;
    };
    this.program = gl.createProgram();
    gl.attachShader(this.program, compile(gl.VERTEX_SHADER, VERTEX));
    gl.attachShader(this.program, compile(gl.FRAGMENT_SHADER, FRAGMENT));
    gl.linkProgram(this.program);
    if (!gl.getProgramParameter(this.program, gl.LINK_STATUS)) throw new Error("Camera preview shader could not link.");
    gl.useProgram(this.program);
    const buffer = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
    const location = gl.getAttribLocation(this.program, "position");
    gl.enableVertexAttribArray(location); gl.vertexAttribPointer(location, 2, gl.FLOAT, false, 0, 0);
    this.texture = gl.createTexture(); gl.bindTexture(gl.TEXTURE_2D, this.texture);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    this.uniforms = Object.fromEntries(["image", "crop", "keyColor", "keyed", "similarity", "feather", "spill", "blueKey", "mirrored"]
      .map(name => [name, gl.getUniformLocation(this.program, name)]));
    gl.uniform1i(this.uniforms.image, 0);
  }
  show(source, value, mirrored) {
    const signature = JSON.stringify(value || {type: "opaque"});
    const media = source?.srcObject || source?.src || null;
    if (source !== this.source || media !== this.media || signature !== this.signature || mirrored !== this.mirrored) {
      this.lastFrame = -Infinity; this.clear();
      this.matte = normalizeMatte(value); this.source = source; this.media = media; this.signature = signature; this.mirrored = mirrored;
    }
    this.canvas.hidden = !source;
  }
  clear() {
    if (this.gl) {this.gl.clearColor(0, 0, 0, 0); this.gl.clear(this.gl.COLOR_BUFFER_BIT);}
    else this.context.clearRect(0, 0, this.canvas.width, this.canvas.height);
  }
  render(wallTime) {
    const source = this.source;
    if (!source || source.readyState < 2 || !source.videoWidth || wallTime - this.lastFrame < (this.gl ? 33 : 100)) return;
    this.lastFrame = wallTime;
    const limit = this.gl ? 720 : 320;
    const width = Math.max(2, Math.min(limit, Math.round((this.canvas.clientWidth || 320) * (globalThis.devicePixelRatio || 1))));
    const height = Math.round(width * 9 / 16);
    if (this.canvas.width !== width || this.canvas.height !== height) {this.canvas.width = width; this.canvas.height = height;}
    const matte = this.matte, keyed = matte.type === "chroma_key";
    if (this.gl) {
      const gl = this.gl, u = this.uniforms, ratio = source.videoWidth / source.videoHeight, target = 16 / 9;
      gl.viewport(0, 0, width, height); gl.useProgram(this.program);
      gl.bindTexture(gl.TEXTURE_2D, this.texture);
      gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL, false);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, source);
      gl.uniform2f(u.crop, Math.min(1, target / ratio), Math.min(1, ratio / target));
      gl.uniform3f(u.keyColor, 0, matte.color === "#00ff00" ? 1 : 0, matte.color === "#0000ff" ? 1 : 0);
      gl.uniform1f(u.keyed, Number(keyed)); gl.uniform1f(u.similarity, matte.similarity || 0);
      gl.uniform1f(u.feather, matte.blend || 0); gl.uniform1f(u.spill, matte.spill || 0);
      gl.uniform1f(u.blueKey, Number(matte.color === "#0000ff")); gl.uniform1f(u.mirrored, Number(this.mirrored));
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
    } else {
      const ctx = this.context, scale = Math.max(width / source.videoWidth, height / source.videoHeight);
      const w = source.videoWidth * scale, h = source.videoHeight * scale;
      ctx.clearRect(0, 0, width, height); ctx.save();
      if (this.mirrored) {ctx.translate(width, 0); ctx.scale(-1, 1);}
      ctx.drawImage(source, (width - w) / 2, (height - h) / 2, w, h); ctx.restore();
      if (keyed) {const frame = ctx.getImageData(0, 0, width, height); processPixels(frame.data, matte); ctx.putImageData(frame, 0, 0);}
    }
  }
}
