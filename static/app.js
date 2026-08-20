"use strict";

const $ = (id) => document.getElementById(id);

// Monotonic token so a slow response from an earlier click cannot overwrite the
// result of a later one. Only the newest request is allowed to render.
let requestSeq = 0;

// Populate the picker from the seeded catalogue. `query` drives the server-side
// search so the catalogue can outgrow a single response.
async function loadCatalogue(query) {
  try {
    const url = query ? `/apps?q=${encodeURIComponent(query)}` : "/apps";
    const apps = await (await fetch(url)).json();
    const list = $("app-list");
    // replaceChildren, not innerHTML: app names and packages are
    // attacker-influenced values in any real deployment, so they are never
    // interpolated into markup. Same rule in render().
    list.replaceChildren();
    apps.forEach((a) => {
      const opt = document.createElement("option");
      opt.value = a.package;
      opt.textContent = a.name;
      list.append(opt);
    });
  } catch {
    /* picker is a convenience; screening still works by typing */
  }
}

function showError(message) {
  $("result").classList.add("hidden");
  $("error").textContent = message;
  $("error").classList.remove("hidden");
}

async function post(body, button) {
  const seq = ++requestSeq;
  $("error").classList.add("hidden");
  if (button) button.disabled = true;

  try {
    const res = await fetch("/screen", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (seq !== requestSeq) return; // superseded by a newer request
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(
        typeof err.detail === "string" ? err.detail : `Request failed (${res.status})`
      );
    }
    render(await res.json());
  } catch (e) {
    if (seq === requestSeq) showError(e.message);
  } finally {
    if (button) button.disabled = false;
  }
}

// Catalogue lookup. Both fields are sent: the server tries the package first and
// falls back to the display name, so an app whose NAME contains a dot still
// resolves instead of being misread as a package and 404ing.
function screenApp(value) {
  const query = (value || $("app-input").value || "").trim();
  if (!query) return;
  return post({ package: query, name: query }, $("screen-btn"));
}

// Ad-hoc screening of metadata the user typed in.
function screenCustom() {
  const val = (id) => $(id).value.trim();
  if (!val("c-package") && !val("c-name")) {
    showError("Enter at least a package name or a display name.");
    return;
  }
  return post(
    {
      package: val("c-package"),
      name: val("c-name"),
      publisher: val("c-publisher"),
      signature: val("c-signature"),
      source: val("c-source") || "unknown",
      permissions: val("c-permissions")
        .split(",")
        .map((p) => p.trim())
        .filter(Boolean),
    },
    $("custom-btn")
  );
}

function render(data) {
  $("verdict").textContent = data.verdict;
  $("score").textContent = data.score;
  $("app-package").textContent = data.app.package || data.app.name;
  $("band").className = `band band-${data.band}`;

  // Say plainly when nothing about this app was verified.
  $("meta-source-tag").textContent =
    data.metadata_source === "submitted" ? "unverified metadata" : "";

  $("meta-name").textContent = data.app.name || "—";
  $("meta-publisher").textContent = data.app.publisher || "not supplied";
  $("meta-signature").textContent = data.app.signature || "not supplied";
  $("meta-source").textContent = data.app.source;
  $("meta-permissions").textContent = data.app.permissions.join(", ") || "none";

  const scored = data.reasons.filter((r) => r.code !== "VERDICT_CAPPED");

  // The badges below sum to raw_score, which is NOT always the final score: the
  // corroboration cap holds it at 59, and a malware signature pins it to 100.
  // Saying so is the difference between an explanation and a discrepancy.
  const total = scored.reduce((sum, r) => sum + r.weight, 0);
  const note = $("score-note");
  if (total !== data.score) {
    note.textContent =
      `Signals below total ${total}. Final score is ${data.score} — ` +
      (data.capped
        ? "held at the top of Suspicious because no identifying signal corroborated a Malicious verdict."
        : total > data.score
        ? "capped at the 100-point maximum."
        : "raised to 100 by a confirmed malware signature.");
    note.classList.remove("hidden");
  } else {
    note.textContent = "";
    note.classList.add("hidden");
  }

  const list = $("reasons");
  list.replaceChildren();
  scored.forEach((r) => {
    const li = document.createElement("li");
    li.className = "reason";

    const head = document.createElement("div");
    head.className = "reason-head";
    const code = document.createElement("code");
    code.textContent = r.code;
    const weight = document.createElement("span");
    weight.className = "weight";
    weight.textContent = `+${r.weight}`;
    head.append(code, weight);

    const detail = document.createElement("p");
    detail.textContent = r.detail;

    li.append(head, detail);

    const ev = r.evidence || {};
    if (Object.keys(ev).length) {
      const evidence = document.createElement("pre");
      evidence.className = "evidence";
      evidence.textContent = JSON.stringify(ev, null, 2);
      li.append(evidence);
    }
    list.append(li);
  });

  $("no-reasons").classList.toggle("hidden", scored.length > 0);

  const capped = data.reasons.find((r) => r.code === "VERDICT_CAPPED");
  $("capped-note").textContent = capped ? capped.detail : "";
  $("capped-note").classList.toggle("hidden", !capped);

  $("result").classList.remove("hidden");
}

$("screen-btn").addEventListener("click", () => screenApp());
$("custom-btn").addEventListener("click", () => screenCustom());
$("app-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter") screenApp();
});

// Refresh the picker from the server as the user types, debounced.
let pickerTimer;
$("app-input").addEventListener("input", (e) => {
  clearTimeout(pickerTimer);
  const q = e.target.value.trim();
  pickerTimer = setTimeout(() => loadCatalogue(q), 200);
});

document.querySelectorAll("button.link").forEach((b) =>
  b.addEventListener("click", () => {
    $("app-input").value = b.dataset.pkg;
    screenApp(b.dataset.pkg);
  })
);

loadCatalogue();
