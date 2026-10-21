/** Hosted recognition controls. Keys remain in the password input only until submission. */
export function money(value) {
  return typeof value === "number" && Number.isFinite(value) ? "$" + value.toFixed(6) : "unavailable";
}
export function quoteText(quote) {
  if (!quote?.available) return "Current pricing unavailable; check OpenRouter before starting.";
  return money(quote.minimum_usd) + "–" + money(quote.maximum_usd) + " estimated for this take";
}
export function reviewSummary(report) {
  return report.flagged_cues + " / " + report.cues.length + " chapters need listening review";
}
export function mountTranscription({config, take, api, privateURL, baseURL}) {
  const $ = id => document.getElementById(id);
  let credentials = config.credentials, stream = null, loadedReview = false, state = config.state;
  const url = name => privateURL(baseURL + "/files/" + name);
  const active = () => ["queued", "running", "cancelling"].includes(state.status);
  const safe = action => async (...args) => {
    try {await action(...args);} catch (error) {$("asr-status").textContent = error.message;}
  };
  function setCredentials(value) {
    credentials = value;
    $("key-summary").textContent = value.configured ? "OpenRouter key connected · " + value.storage : "Connect your OpenRouter key";
    $("remember-key").disabled = !value.can_remember;
    $("remember-key").checked = value.can_remember;
    $("forget-key").disabled = !value.configured;
    $("key-status").textContent = value.error || (value.configured ? "The key is held by the local backend." : "Enter your key here. It is never written to video plans or transcripts.");
    $("asr-start").disabled = active() || !value.configured;
    if (!value.configured) $("key-settings").open = true;
  }
  async function loadReview() {
    if (loadedReview) return;
    const response = await fetch(url("transcript-review.json"));
    if (!response.ok) throw new Error("Could not load the listening review");
    const report = await response.json();
    $("review-summary").textContent = reviewSummary(report);
    $("review-note").textContent = report.status + " " + report.timing_note;
    $("review-audio").src = privateURL(baseURL + "/audio");
    const list = $("review-chapters");
    list.replaceChildren();
    for (const cue of report.cues) {
      const item = document.createElement("details");
      item.className = "review-chapter"; item.dataset.flagged = String(Boolean(cue.differences.length));
      const summary = document.createElement("summary");
      summary.textContent = (cue.differences.length ? "Review · " : "Matches · ") + cue.title;
      const listen = document.createElement("button");
      listen.type = "button"; listen.textContent = "Listen from " + Math.floor(cue.start / 60) + ":" + String(Math.floor(cue.start % 60)).padStart(2, "0");
      listen.onclick = safe(async () => {
        const audio = $("review-audio");
        audio.currentTime = Math.max(0, cue.start - .5);
        await audio.play();
      });
      const columns = document.createElement("div"); columns.className = "review-columns";
      for (const [label, text] of [["SCRIPT", cue.script], ["WHISPER HEARD", cue.transcript || "(No speech recognized)"]]) {
        const column = document.createElement("div"), heading = document.createElement("p"), body = document.createElement("p");
        heading.className = "eyebrow"; heading.textContent = label;
        body.textContent = text; column.append(heading, body); columns.append(column);
      }
      const differences = document.createElement("ul"); differences.className = "review-differences";
      for (const difference of cue.differences) {
        const row = document.createElement("li");
        const kind = {delete: "Missing", insert: "Additional", replace: "Different"}[difference.kind] || "Different";
        row.textContent = kind + ": " + (difference.script ? "script “" + difference.script + "”" : "") +
          (difference.script && difference.transcript ? " → " : "") +
          (difference.transcript ? "heard “" + difference.transcript + "”" : "");
        differences.append(row);
      }
      item.append(summary, listen, columns, differences); list.append(item);
    }
    $("listening-review").hidden = false;
    $("listening-review").open = true;
    $("show-matching").onchange = () => list.classList.toggle("show-matching", $("show-matching").checked);
    for (const [id, name] of [
      ["download-transcript", "transcript.txt"], ["download-recognized", "recognized.en.srt"],
      ["download-review", "transcript-review.json"],
    ]) {
      $(id).href = url(name); $(id).download = name;
    }
    $("asr-downloads").hidden = false;
    loadedReview = true;
  }
  function update(value) {
    state = value;
    $("asr-progress").value = state.percent;
    $("asr-percent").textContent = state.percent.toFixed(1) + "%";
    $("asr-status").textContent = state.message;
    $("asr-cost").textContent = "Reported total: " + money(state.reported_cost_usd) +
      (state.cost_complete ? "" : " (partial; some usage missing)");
    $("asr-start").disabled = active() || !credentials.configured || state.status === "ready";
    $("asr-start").textContent = ["error", "cancelled"].includes(state.status) ? "Resume transcription" : "Transcribe & check narration";
    $("asr-cancel").hidden = !active();
    $("asr-cancel").disabled = state.status === "cancelling";
    if (["ready", "error", "cancelled"].includes(state.status)) stream?.close();
    if (state.status === "ready") loadReview().catch(error => {$("asr-status").textContent = error.message;});
  }
  function observe() {
    stream?.close();
    if (!active()) return;
    stream = new EventSource(privateURL(baseURL + "/transcription/events"));
    stream.onmessage = event => update(JSON.parse(event.data));
    stream.onerror = () => {$("asr-status").textContent = "Reconnecting to transcription progress…";};
  }
  $("api-key-form").onsubmit = safe(async event => {
    event.preventDefault();
    const input = $("openrouter-key"), button = $("connect-key");
    button.disabled = true;
    try {
      setCredentials(await api("/delivery/credentials", {key: input.value, remember: $("remember-key").checked}));
      $("key-settings").open = false;
      update(state);
    } finally {input.value = ""; button.disabled = false;}
  });
  $("forget-key").onclick = safe(async () => {
    setCredentials(await api("/delivery/credentials/forget", {})); update(state);
  });
  $("asr-start").onclick = safe(async () => {
    $("asr-start").disabled = true;
    try {update(await api("/delivery/transcription/start", {take})); observe();}
    catch (error) {$("asr-start").disabled = !credentials.configured; throw error;}
  });
  $("asr-cancel").onclick = safe(async () => update(await api("/delivery/transcription/cancel", {take})));
  setCredentials(credentials); update(state); observe();
  fetch(privateURL(baseURL + "/transcription/quote"))
    .then(async response => {
      if (!response.ok) throw new Error("Pricing unavailable");
      $("asr-estimate").textContent = quoteText(await response.json());
    }).catch(() => {$("asr-estimate").textContent = quoteText(null);});
  return () => {stream?.close(); $("openrouter-key").value = "";};
}
