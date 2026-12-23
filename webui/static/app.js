"use strict";
(() => {
  const $ = (s, el = document) => el.querySelector(s),
    $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const csrf = $("meta[name=csrf]")?.content;
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));

  // ---- messages
  const icon = (name) => {
    const s = $("#ic-" + name).content.firstElementChild.cloneNode(true);
    return s;
  };
  function say(text, kind = "ok", keep = false) {
    const box = document.createElement("div"),
      p = document.createElement("span"),
      x = document.createElement("button");
    box.className = "say " + (kind === "no" ? "no" : "");
    p.textContent = text;
    x.setAttribute("aria-label", "Dismiss");
    x.append(icon("x"));
    x.onclick = () => box.remove();
    const first = icon(kind === "no" ? "alert" : kind === "busy" ? "busy" : "check");
    if (kind === "busy") first.classList.add("spin");
    box.append(first, p, x);
    $("#says").append(box);
    if (!keep) setTimeout(() => box.matches(":hover,:focus-within") || box.remove(), kind === "no" ? 12000 : 6000);
    return box;
  }

  // ---- dialogs
  function open(dlg) {
    return new Promise((done) => {
      dlg.returnValue = "";
      dlg.showModal();
      dlg.addEventListener("close", () => done(dlg.returnValue === "yes"), { once: true });
    });
  }
  async function ask(d, label) {
    const dlg = $("#ask"),
      name = d.name || "",
      input = $("input", dlg);
    $("h2", dlg).textContent = d.confirm || "Are you sure?";
    $("p", dlg).textContent = d.detail || "";
    $(".typed", dlg).hidden = !name;
    input.required = !!name;
    input.value = "";
    $("b", dlg).textContent = name;
    input.pattern = name.replace(/[.*+?^${}()|[\]\\\/-]/g, "\\$&");
    $("button[value=yes]", dlg).textContent = d.yes || label;
    return (await open(dlg)) ? { ok: true, name: input.value } : { ok: false };
  }
  async function askCode() {
    const dlg = $("#code"),
      input = $("input", dlg),
      err = $(".bad", dlg);
    err.textContent = "";
    for (;;) {
      input.value = "";
      if (!(await open(dlg))) return false;
      const r = await send("/api/confirm", { code: input.value });
      if (r.ok) return true;
      err.textContent = r.data.error;
    }
  }
  function show(title, note, text) {
    const dlg = $("#show");
    $("h2", dlg).textContent = title;
    $("p", dlg).textContent = note;
    $("pre", dlg).textContent = text;
    return open(dlg);
  }

  // ---- talking to the server
  async function send(url, data) {
    try {
      const r = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF": csrf },
        body: JSON.stringify(data),
      });
      const body = await r.json().catch(() => ({ error: "The gateway did not give a usable answer. Try again." }));
      return { ok: r.ok, data: body };
    } catch {
      return { ok: false, data: { error: "Could not reach the gateway. Check your connection and try again." } };
    }
  }
  async function follow(task, text) {
    const box = say(text, "busy", true),
      url = `/api/tasks/${task.machine}/${encodeURIComponent(task.upid)}`;
    for (let misses = 0; misses < 20;) {
      await wait(1500);
      let t;
      try {
        const r = await fetch(url);
        t = await r.json();
        if (!r.ok) throw 0;
        misses = 0;
      } catch {
        misses++;
        continue;
      }
      if (!t.done) continue;
      box.remove();
      if (t.ok) say(`${t.name}: done.`);
      else {
        const b = say(`${t.name} failed: ${t.result}`, "no", true),
          pre = document.createElement("pre");
        pre.textContent = t.log.slice(-25).join("\n");
        b.append(pre);
      }
      return t.ok;
    }
    box.remove();
    say("Lost track of this task. Open Activity to see how it ended.", "no");
  }

  document.addEventListener("submit", async (e) => {
    const form = e.target.closest("form[data-api]");
    if (!form) return;
    e.preventDefault();
    const btn = e.submitter || $("button", form),
      d = { ...form.dataset, ...btn.dataset };
    const data = Object.fromEntries(new FormData(form, e.submitter));
    if (d.confirm) {
      const a = await ask(d, btn.textContent.trim());
      if (!a.ok) return;
      if (d.name) data.confirm = a.name;
    }
    if (btn.getAttribute("aria-busy") === "true") return;
    btn.setAttribute("aria-busy", "true");
    let r = await send(d.api, data);
    if (r.data.need_code && (await askCode())) r = await send(d.api, data);
    btn.removeAttribute("aria-busy");
    if (!r.ok) {
      if (!r.data.need_code) say(r.data.error, "no");
      return;
    }
    if (r.data.link) await show("Send this link", r.data.message, r.data.link);
    else if (r.data.codes)
      await show(
        "New recovery codes",
        "Save these now. Each works once if you lose your phone. They are not shown again.",
        r.data.codes.join("\n"),
      );
    if (form.dataset.reset !== undefined) form.reset();
    if (editor && form === editor.form) saved = editor.value;
    if (r.data.task) {
      const good = await follow(r.data.task, r.data.message);
      if (good && d.then) {
        await wait(1500);
        location = d.then;
        return;
      }
    } else {
      if (!r.data.link && !r.data.codes) say(r.data.message);
      if (d.then) {
        await wait(900);
        location = d.then;
        return;
      }
    }
    await wait(form.dataset.api.includes("/files/") ? 0 : 1200);
    refresh(true);
    await wait(3500);
    refresh();
  });

  document.addEventListener("click", async (e) => {
    const c = e.target.closest("[data-copy]");
    if (!c) return;
    const text = c.dataset.copy ? $(c.dataset.copy).textContent : "";
    try {
      await navigator.clipboard.writeText(text);
      c.textContent = "Copied";
    } catch {
      getSelection().selectAllChildren($(c.dataset.copy));
    }
    setTimeout(() => (c.textContent = "Copy"), 2000);
  });

  // ---- keep readings current without losing the person's place
  let failures = 0;
  async function refresh(all) {
    const live = $$(".live[id]").filter((x) => all || x.dataset.still === undefined);
    if (!live.length || document.hidden || $("dialog[open]")) return;
    let doc;
    try {
      const r = await fetch(location.href);
      if (r.redirected && new URL(r.url).pathname.startsWith("/login")) {
        location.reload();
        return;
      }
      if (!r.ok) throw 0;
      doc = new DOMParser().parseFromString(await r.text(), "text/html");
      failures = 0;
    } catch {
      failures++;
    }
    $("#lost").hidden = failures < 2;
    if (!doc) return;
    for (const old of live) {
      const fresh = doc.getElementById(old.id),
        on = document.activeElement;
      if (!fresh || fresh.innerHTML === old.dataset.last) continue;
      if (old.contains(on) && on.matches("input,select,textarea")) continue;
      const href = old.contains(on) ? on.getAttribute("href") : null;
      // A button in use keeps its place, except right after an action, when the list must be right.
      if (old.contains(on) && !href && !all) continue;
      const lost = old.contains(on) && !href;
      const opened = $$("details[open][id]", old).map((x) => x.id),
        last = fresh.innerHTML;
      // Move the current fill heights over first, so levels glide instead of jumping.
      const levels = new Map(
        $$(".field[href]", old).map((f) => [f.getAttribute("href"), f.style.getPropertyValue("--f")]),
      );
      const changes = [];
      for (const f of $$(".field[href]", fresh)) {
        const was = levels.get(f.getAttribute("href")),
          now = f.style.getPropertyValue("--f");
        if (was && was !== now) {
          f.style.setProperty("--f", was);
          changes.push([f, now]);
        }
      }
      const nodes = [...fresh.childNodes].map((n) => document.adoptNode(n));
      old.replaceChildren(...nodes);
      old.dataset.last = last;
      if (changes.length) {
        old.offsetHeight;
        changes.forEach(([f, v]) => f.style.setProperty("--f", v));
      }
      opened.forEach((id) => {
        const x = document.getElementById(id);
        if (x) x.open = true;
      });
      if (lost) $("#main").focus({ preventScroll: true });
      if (href) $(`a[href="${CSS.escape(href)}"]`, old)?.focus({ preventScroll: true });
    }
    filter();
  }
  setInterval(() => refresh(), 10000);
  document.addEventListener("visibilitychange", () => document.hidden || refresh());

  // ---- uploads
  function put(url, file, box) {
    return new Promise((done) => {
      const x = new XMLHttpRequest();
      x.open("POST", url);
      x.setRequestHeader("X-CSRF", csrf);
      x.setRequestHeader("Content-Type", "application/octet-stream");
      x.upload.onprogress = (e) => {
        $("span", box).textContent = `Uploading ${file.name}: ${Math.round((100 * e.loaded) / e.total)}%`;
      };
      x.onload = () => {
        let d = {};
        try {
          d = JSON.parse(x.responseText);
        } catch {}
        done({ ok: x.status === 200, data: { error: "The upload was refused. The file may be too big.", ...d } });
      };
      x.onerror = () =>
        done({ ok: false, data: { error: "The upload was cut off. Check your connection and try again." } });
      x.send(file);
    });
  }
  async function upload(list, d) {
    const names = new Set($$("[data-name-is]").map((r) => r.dataset.nameIs));
    for (const file of list) {
      const there = names.has(file.name);
      if (
        there &&
        !(
          await ask({
            confirm: `Replace ${file.name}?`,
            detail: "A file with this name is already here. What is in it now will be lost.",
            yes: "Replace",
          })
        ).ok
      )
        continue;
      const box = say(`Uploading ${file.name}`, "busy", true);
      const r = await put(
        `${d.upload}?${new URLSearchParams({ path: d.path, name: file.name, ...(there && { replace: 1 }) })}`,
        file,
        box,
      );
      box.remove();
      say(r.ok ? r.data.message : r.data.error, r.ok ? "ok" : "no");
    }
    refresh(true);
  }
  document.addEventListener("change", (e) => {
    const i = e.target;
    if (i.dataset.upload) {
      upload([...i.files], i.dataset);
      i.value = "";
    }
  });
  const drop = $("[data-drop]"),
    target = $("[data-upload]");
  if (drop && target) {
    for (const on of ["dragover", "dragleave", "drop"])
      drop.addEventListener(on, (e) => {
        e.preventDefault();
        drop.classList.toggle("over", on === "dragover");
      });
    drop.addEventListener("drop", (e) => upload([...e.dataTransfer.files], target.dataset));
  }
  // Leaving with unsaved text asks first.
  const editor = $("#editor");
  let saved = editor?.value;
  if (editor) {
    addEventListener("beforeunload", (e) => {
      if (editor.value !== saved) e.preventDefault();
    });
    editor.addEventListener("keydown", (e) => {
      if (e.key === "s" && (e.ctrlKey || e.metaKey)) {
        e.preventDefault();
        editor.form.requestSubmit();
      }
    });
  }

  // ---- small helpers
  function filter() {
    const box = $("[data-filter]");
    if (!box) return;
    const words = box.value.toLowerCase().split(/\s+/);
    let shown = 0;
    $$(box.dataset.filter).forEach((r) => {
      r.hidden = !words.every((w) => r.textContent.toLowerCase().includes(w));
      shown += !r.hidden;
    });
    const none = $("#none");
    if (none) none.hidden = shown > 0;
  }
  document.addEventListener("input", (e) => {
    if (e.target.matches("[data-filter]")) filter();
    if (e.target.matches("[data-shows]")) modes();
    if (e.target.matches("[data-go]")) location = e.target.dataset.go + encodeURIComponent(e.target.value);
  });
  function modes() {
    $$("[data-shows]").forEach((s) =>
      $$(s.dataset.shows).forEach((x) => {
        x.hidden = s.value !== "static";
        $$("input", x).forEach((i) => (i.disabled = x.hidden));
      }),
    );
  }
  modes();
  $(".menu")?.addEventListener("click", (e) => {
    const on = $(".rail").classList.toggle("open");
    e.currentTarget.setAttribute("aria-expanded", on);
  });

  window.gateway = { say, askCode, send };
})();
