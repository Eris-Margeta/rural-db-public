// crush-worklet.js - AudioWorkletProcessor for fidelity.mjs (served as a file so a strict CSP allows it).
class Crush extends AudioWorkletProcessor {
  static get parameterDescriptors() {
    return [
      { name: "bits", defaultValue: 16, minValue: 2, maxValue: 24, automationRate: "k-rate" },
      { name: "ratio", defaultValue: 1, minValue: 0.005, maxValue: 1, automationRate: "k-rate" },
    ];
  }
  constructor() {
    super();
    this.ph = [1, 1];
    this.held = [0, 0];
  }
  process(inputs, outputs, params) {
    const inp = inputs[0],
      out = outputs[0];
    const bits = params.bits[0],
      ratio = params.ratio[0],
      lv = Math.pow(2, bits - 1);
    const bypass = bits >= 16 && ratio >= 0.999;
    for (let c = 0; c < out.length; c++) {
      const i0 = inp[c] || inp[0],
        o = out[c];
      if (!i0) {
        o.fill(0);
        continue;
      }
      if (bypass) {
        o.set(i0);
        continue;
      }
      let ph = this.ph[c],
        held = this.held[c];
      for (let i = 0; i < o.length; i++) {
        ph += ratio;
        if (ph >= 1) {
          ph -= 1;
          held = Math.round(i0[i] * lv) / lv;
        }
        o[i] = held;
      }
      this.ph[c] = ph;
      this.held[c] = held;
    }
    return true;
  }
}
registerProcessor("bembe-crush", Crush);
