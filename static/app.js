"use strict";

const $ = (id) => document.getElementById(id);

// Populate the picker from the seeded catalogue.
async function loadCatalogue() {
  try {
    const apps = await (await fetch("/apps")).json();
    const list = $("app-list");
    list.textContent = "";
    // Built via the DOM rather than innerHTML: app names and packages are
    // attacker-influenced values in any real deployment, so they are never
    // interpolated into markup. Same rule in render().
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

async function screenApp(value) {
  const query = (value || $("app-input").value || "").trim();
  if (!query) return;

  $("error").classList.add("hidden");
  $("screen-btn").disabled = true;

  // Package names contain dots; anything else is treated as a display name.
  const body = query.includes(".") ? { package: query } : { name: query };

  try {
    const res = await fetch("/screen", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `Request failed (${res.status})`);
    }
    render(await res.json());
  } catch (e) {
    $("result").classList.add("hidden");
    $("error").textContent = e.message;
    $("error").classList.remove("hidden");
  } finally {
    $("screen-btn").disabled = false;
  }
}

function render(data) {
  $("verdict").textContent = data.verdict;
  $("score").textContent = data.score;
  $("app-package").textContent = data.app.package;
  $("band").className = `band band-${data.band}`;

  $("meta-name").textContent = data.app.name;
  $("meta-publisher").textContent = data.app.publisher;
  $("meta-signature").textContent = data.app.signature;
  $("meta-source").textContent = data.app.source;
  $("meta-permissions").textContent = data.app.permissions.join(", ") || "none";

  // Reasons panel: the weight and the evidence, so the score is auditable.
  const scored = data.reasons.filter((r) => r.code !== "VERDICT_CAPPED");
  const list = $("reasons");
  list.innerHTML = "";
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
$("app-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter") screenApp();
});
document.querySelectorAll("button.link").forEach((b) =>
  b.addEventListener("click", () => {
    $("app-input").value = b.dataset.pkg;
    screenApp(b.dataset.pkg);
  })
);

loadCatalogue();
