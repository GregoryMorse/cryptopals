# Challenge 50 browser demonstration

Run `python -m http.server 8000` from this directory and open `http://localhost:8000/`. The loader downloads `forged.js` as raw bytes, computes the challenge AES-CBC/PKCS#7 tag, and inserts the script into the DOM only if it matches the published tag. It alerts “Ayo, the Wu is back!”.

WebCrypto AES-CBC automatically adds PKCS#7 padding ([W3C specification](https://www.w3.org/TR/webcrypto/#aes-cbc)). The verifier pads the challenge source explicitly, encrypts it, and takes the last ciphertext block *before* WebCrypto’s additional padding block. The Python and C# solutions generate `forged.js` byte for byte. This demo uses the challenge’s publicly known key and deliberately broken MAC-as-hash design.
