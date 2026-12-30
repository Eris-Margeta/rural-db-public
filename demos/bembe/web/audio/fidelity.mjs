// fidelity.mjs - bit-depth + sample-rate crush (AudioWorklet from ./crush-worklet.js, WaveShaper fallback) + reverb that blooms with fidelity.

export function createFidelity(ctx) {
  const input = ctx.createGain(),
    output = ctx.createGain();
  const pre = ctx.createGain(),
    post = ctx.createGain();
  const shaper = ctx.createWaveShaper(),
    lp = ctx.createBiquadFilter();
  lp.type = "lowpass";
  lp.frequency.value = 20000;
  const dry = ctx.createGain(),
    wet = ctx.createGain(),
    conv = ctx.createConvolver();
  wet.gain.value = 0;
  // reverb impulse (generated)
  const len = Math.floor(ctx.sampleRate * 1.6),
    ir = ctx.createBuffer(2, len, ctx.sampleRate);
  for (let c = 0; c < 2; c++) {
    const d = ir.getChannelData(c);
    let s = 777 + c * 91;
    for (let i = 0; i < len; i++) {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      d[i] = (s / 2147483648 - 1) * Math.pow(1 - i / len, 2.6);
    }
  }
  conv.buffer = ir;
  input.connect(pre);
  pre.connect(shaper);
  shaper.connect(lp);
  lp.connect(post); // fallback path
  post.connect(dry);
  dry.connect(output);
  post.connect(conv);
  conv.connect(wet);
  wet.connect(output);

  let boostV = 0,
    node = null,
    value = 0.5,
    mode = "waveshaper",
    lastBits = -1;
  const self = {
    input,
    output,
    get value() {
      return value;
    },
    get mode() {
      return mode;
    },
    setFidelity,
    boost(v, secs = 1) {
      boostV = v;
      refreshWet(secs);
    },
    ready: Promise.resolve(false),
  };

  function setFidelity(f) {
    value = Math.min(1, Math.max(0, +f || 0));
    const bits = Math.round(4 + 12 * Math.pow(value, 0.8));
    const sr = ctx.sampleRate;
    const rate = Math.min(sr, 8000 * Math.pow(sr / 8000, Math.pow(value, 0.9)));
    const t = ctx.currentTime;
    if (node) {
      node.parameters.get("bits").setValueAtTime(bits, t);
      node.parameters.get("ratio").setValueAtTime(Math.min(1, rate / sr), t);
    } else if (bits !== lastBits) {
      lastBits = bits;
      if (bits >= 11) shaper.curve = null;
      else {
        const n = 4096,
          c = new Float32Array(n),
          lv = Math.pow(2, bits - 1);
        for (let i = 0; i < n; i++) c[i] = Math.round(((i / (n - 1)) * 2 - 1) * lv) / lv;
        shaper.curve = c;
      }
    }
    lp.frequency.setTargetAtTime(Math.min(20000, rate * 0.45), t, 0.05);
    refreshWet(0.2);
  }
  function refreshWet(tc) {
    const base = value < 0.3 ? 0 : Math.pow((value - 0.3) / 0.7, 2) * 0.5;
    wet.gain.setTargetAtTime(Math.max(base, boostV), ctx.currentTime, tc);
  }

  if (typeof AudioWorkletNode !== "undefined" && ctx.audioWorklet && typeof URL !== "undefined") {
    self.ready = (async () => {
      try {
        await ctx.audioWorklet.addModule(new URL("./crush-worklet.js", import.meta.url).href);
        node = new AudioWorkletNode(ctx, "bembe-crush", {
          numberOfInputs: 1,
          numberOfOutputs: 1,
          outputChannelCount: [2],
          channelCount: 2,
          channelCountMode: "explicit",
        });
        pre.disconnect();
        shaper.disconnect();
        lp.disconnect();
        pre.connect(node);
        node.connect(lp);
        lp.connect(post); // lp still tracks the "rate" so aliasing stays gentle
        mode = "worklet";
        setFidelity(value);
        return true;
      } catch (e) {
        node = null;
        return false;
      }
    })();
  }
  setFidelity(value);
  return self;
}
