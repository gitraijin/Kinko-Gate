"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  const rd = new URLSearchParams(location.search).get("rd") || "/";
  const sections = ["loading", "session", "choose", "scan", "approve", "error"];
  let info = null;

  function show(name) {
    for (const s of sections) $("s-" + s).hidden = s !== name;
  }
  function fail(msg) {
    $("error-text").textContent = msg || "Something went wrong.";
    show("error");
  }

  async function api(path, body) {
    const res = await fetch("/_gate/api/" + path, body === undefined ? { cache: "no-store" } : {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    });
    let data = {};
    try { data = await res.json(); } catch (e) { /* empty */ }
    if (!res.ok && !data.error) data.error = "The gate answered " + res.status + ".";
    return data;
  }

  async function load() {
    info = await api("info");
    $("title").textContent = info.name || "Kinko Gate";
    $("host").textContent = info.host || "";
    if (info.session) {
      $("session-name").textContent = info.session.name;
      show("session");
      return;
    }
    if (!info.protected) return fail("This host is not configured in the gate.");
    if (info.hint) {
      $("hint").hidden = false;
      $("hint-name").textContent = info.hint.name;
      $("hint-state").textContent = !info.hint.paired
        ? "No signer app paired yet."
        : info.hint.online ? "Your signer app is online." : "Your signer app is not connected right now; open it if the request does not arrive.";
      $("push").disabled = !info.hint.paired;
      $("npub").value = info.hint.npub;
    } else {
      $("other").open = true;
    }
    $("nip07").hidden = !window.nostr;
    show("choose");
  }

  async function follow(attempt, what) {
    let last = "";
    for (;;) {
      const st = await api("attempt?id=" + encodeURIComponent(attempt) + "&last=" + last);
      if (st.error) return fail(st.error);
      last = st.status;
      if (st.status === "ok") { location.replace(st.rd || rd); return; }
      if (st.status === "error") return fail(st.message);
      if (st.status === "approve") {
        $("approve-what").textContent = what;
        show("approve");
      }
    }
  }

  async function push(npub) {
    const r = await api("start", { mode: "push", npub, rd });
    if (r.error) return fail(r.error);
    follow(r.attempt, "“Log in to " + info.host + "”");
  }

  $("push").addEventListener("click", () => push($("npub").value || (info.hint && info.hint.npub)));
  $("npub-form").addEventListener("submit", (e) => { e.preventDefault(); push($("npub").value.trim()); });

  $("pair").addEventListener("click", async () => {
    const r = await api("start", { mode: "pair", rd });
    if (r.error) return fail(r.error);
    $("qr").src = "/_gate/api/qr?id=" + encodeURIComponent(r.attempt);
    $("qr-link").href = r.uri;
    $("copy").onclick = () => navigator.clipboard && navigator.clipboard.writeText(r.uri).then(() => { $("copy").textContent = "Copied"; });
    show("scan");
    follow(r.attempt, "“Log in to " + info.host + "”");
  });

  $("nip07").addEventListener("click", async () => {
    const r = await api("start", { mode: "nip07", rd });
    if (r.error) return fail(r.error);
    let ev;
    try { ev = await window.nostr.signEvent(r.template); } catch (e) { return fail("The extension did not sign."); }
    const done = await api("nip07", { attempt: r.attempt, event: ev });
    if (done.error) return fail(done.error);
    follow(r.attempt, "");
  });

  $("again").addEventListener("click", () => { show("loading"); load(); });
  load().catch(() => fail("The gate is not reachable."));
})();
