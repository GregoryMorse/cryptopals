import {processPixels} from "./matte.mjs";
self.onmessage = async ({data: {width, height, buffer, matte}}) => {
  try {
    const pixels = new Uint8ClampedArray(buffer);
    processPixels(pixels, matte);
    const canvas = new OffscreenCanvas(width, height);
    canvas.getContext("2d").putImageData(new ImageData(pixels, width, height), 0, 0);
    const png = await canvas.convertToBlob({type: "image/png"});
    self.postMessage({png, width, height});
  } catch (error) {self.postMessage({error: error.message});}
};
