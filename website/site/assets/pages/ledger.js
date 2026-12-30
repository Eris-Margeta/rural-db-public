/* /ledger/ — illustrative checked-transfer model. Not the RURAL engine. */
(() => {
  const $ = (id) => document.getElementById(id);
  const form = $("lg-form");
  if (!form) return;

  // live float demonstration
  const fl = $("lg-float-out");
  if (fl) fl.textContent = String(Number(2n ** 53n + 1n));

  const MAX = 2n ** 63n - 1n;
  const CAP = 6;
  const START = { A: 5000n, B: 1200n };
  let bal, receipts, keyN;

  const reset = () => {
    bal = { ...START };
    receipts = new Map();
    keyN = 1;
    $("lg-key").value = "req-1";
    $("lg-amount").value = "250";
    render("Reset. Ready.", "");
  };

  const render = (msg, kind) => {
    $("lg-a").textContent = bal.A.toString();
    $("lg-b").textContent = bal.B.toString();
    $("lg-t").textContent = (bal.A + bal.B).toString();
    $("lg-count").textContent = receipts.size + " of " + CAP;
    const rows = $("lg-rows");
    rows.textContent = "";
    if (!receipts.size) {
      const tr = document.createElement("tr"),
        td = document.createElement("td");
      td.colSpan = 5;
      td.className = "muted";
      td.textContent = "No receipts yet.";
      tr.appendChild(td);
      rows.appendChild(tr);
    }
    for (const r of receipts.values()) {
      const tr = document.createElement("tr");
      [r.seq, r.key, (r.dir === "AB" ? "A to B " : "B to A ") + r.amt, r.a, r.b].forEach((v) => {
        const td = document.createElement("td");
        td.textContent = String(v);
        tr.appendChild(td);
      });
      rows.appendChild(tr);
    }
    const out = $("lg-result");
    out.textContent = msg;
    out.dataset.kind = kind;
  };

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const key = $("lg-key").value.trim();
    const raw = $("lg-amount").value.trim();
    const dir = $("lg-dir").value;
    if (!key) return render("Refused: an idempotency key is required.", "refuse");
    if (!/^[0-9]{1,25}$/.test(raw))
      return render("Refused: the amount must be whole digits.", "refuse");
    const amt = BigInt(raw);
    if (amt === 0n) return render("Refused: the amount must be above zero.", "refuse");
    if (amt > MAX)
      return render("Refused: the amount is outside the signed 64-bit range.", "refuse");

    const payload = dir + ":" + amt;
    const prior = receipts.get(key);
    if (prior) {
      if (prior.payload === payload)
        return render(
          "Replayed receipt " +
            prior.seq +
            ". The original result was returned and nothing was applied twice. A is " +
            prior.a +
            ", B is " +
            prior.b +
            ".",
          "replay",
        );
      return render(
        'Refused: key "' + key + '" is already bound to a different request.',
        "refuse",
      );
    }
    if (receipts.size >= CAP)
      return render(
        "Refused: the receipt table is full (" + CAP + "). Receipts are never evicted.",
        "refuse",
      );

    const [s, d] = dir === "AB" ? ["A", "B"] : ["B", "A"];
    if (bal[s] < amt)
      return render(
        "Refused: insufficient funds. Account " + s + " holds " + bal[s] + ". Nothing changed.",
        "refuse",
      );
    if (bal[d] + amt > MAX)
      return render(
        "Refused: overflow. Account " + d + " would pass 9223372036854775807. Nothing changed.",
        "refuse",
      );

    bal[s] -= amt;
    bal[d] += amt;
    const seq = receipts.size + 1;
    receipts.set(key, {
      seq,
      key,
      dir,
      amt: amt.toString(),
      payload,
      a: bal.A.toString(),
      b: bal.B.toString(),
    });
    render(
      "Committed as receipt " + seq + ". Press Transfer again with the same key to see a replay.",
      "ok",
    );
  });

  $("lg-newkey").addEventListener("click", () => {
    keyN += 1;
    while (receipts.has("req-" + keyN)) keyN += 1;
    $("lg-key").value = "req-" + keyN;
    $("lg-result").textContent = 'New key "req-' + keyN + '" ready.';
    $("lg-result").dataset.kind = "";
  });
  $("lg-p-overflow").addEventListener("click", () => {
    bal.B = MAX - 100n;
    $("lg-amount").value = "250";
    $("lg-dir").value = "AB";
    render(
      "Account B set to " + bal.B + ". Transfer 250 from A to B to hit the overflow refusal.",
      "",
    );
  });
  $("lg-p-drain").addEventListener("click", () => {
    $("lg-amount").value = (bal.A + 1n).toString();
    $("lg-dir").value = "AB";
    render("Amount set to " + (bal.A + 1n) + ", one more than A holds. Press Transfer.", "");
  });
  $("lg-reset").addEventListener("click", reset);

  reset();
})();
