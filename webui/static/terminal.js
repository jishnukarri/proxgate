"use strict";
(() => {
  const box = document.querySelector(".term");
  if (!box) return;
  const state = document.querySelector("#term-state"),
    again = document.querySelector("#again");
  const term = new Terminal({
    fontFamily: 'ui-monospace, "Cascadia Mono", Menlo, Consolas, monospace',
    fontSize: 14,
    cursorBlink: !matchMedia("(prefers-reduced-motion: reduce)").matches,
    scrollback: 5000,
    theme: {
      background: "#14092f",
      foreground: "#f3f4fe",
      cursor: "#4cc9f0",
      cursorAccent: "#14092f",
      selectionBackground: "#4361ee99",
      black: "#2a1a55",
      red: "#ff6fa9",
      green: "#7ee0b0",
      yellow: "#ffd479",
      blue: "#8ea2ff",
      magenta: "#cf9cf5",
      cyan: "#4cc9f0",
      white: "#e6e7fb",
      brightBlack: "#8e8ab0",
      brightRed: "#ff9cc4",
      brightGreen: "#a6f0cb",
      brightYellow: "#ffe3a8",
      brightBlue: "#b3c0ff",
      brightMagenta: "#e2c2fb",
      brightCyan: "#9be2f8",
      brightWhite: "#ffffff",
    },
  });
  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  const show = () => {
    box.hidden = false;
    const keys = document.querySelector(".keys");
    if (keys) keys.hidden = false;
    if (!term.element) term.open(box);
    fit.fit();
  };
  const linkUp = document.querySelector("#link-up");
  let ws;
  const type = (d) => {
    if (ws?.readyState === 1) ws.send("0" + d);
  };
  const size = () => {
    if (ws?.readyState === 1) ws.send(`1${term.cols}:${term.rows}`);
  };
  function connect() {
    let needCode = false,
      got = false;
    again.hidden = true;
    state.textContent = "Connecting";
    show();
    const s = (ws = new WebSocket(
      `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}${box.dataset.socket}`,
    ));
    s.binaryType = "arraybuffer";
    s.onopen = () => {
      term.focus();
    };
    s.onmessage = (e) => {
      const bytes = new Uint8Array(e.data);
      if (!got && bytes.length === 4 && new TextDecoder().decode(bytes) === "code") {
        needCode = true;
        return;
      }
      if (!got) {
        got = true;
        state.textContent = "Connected";
        size();
        if (linkUp) linkUp.disabled = false;
      }
      term.write(bytes);
    };
    s.onclose = async () => {
      if (needCode && (await gateway.askCode())) return connect();
      state.textContent = "Disconnected";
      again.textContent = "Connect again";
      again.hidden = false;
      if (linkUp) linkUp.disabled = true;
    };
  }
  term.onData(type);
  term.onResize(size);
  new ResizeObserver(() => {
    if (!box.hidden) fit.fit();
  }).observe(box);
  document.querySelectorAll("[data-key]").forEach(
    (b) =>
      (b.onclick = () => {
        type(JSON.parse(`"${b.dataset.key}"`));
        term.focus();
      }),
  );
  again.onclick = () => {
    term.reset();
    connect();
  };
  addEventListener("beforeunload", () => ws?.close());
  // Types the line that lets the gateway in, then asks whether it worked.
  if (linkUp)
    linkUp.onclick = async () => {
      linkUp.disabled = true;
      type(linkUp.dataset.line + "\r");
      await new Promise((done) => setTimeout(done, 1500));
      const r = await gateway.send(linkUp.dataset.check, {});
      if (r.ok) {
        gateway.say(r.data.message);
        setTimeout(() => location.reload(), 1500);
        return;
      }
      linkUp.disabled = ws?.readyState !== 1;
      gateway.say(`${r.data.error}. Check that you are signed in as root in the shell, then try again.`, "no");
    };
  if (box.dataset.wait === undefined) connect();
})();
