/*
 * Session countdown for pages served by Django with SessionTimeoutMiddleware.
 *
 * The server decides when the session ends; this script only shows it. It polls the status
 * endpoint (a passive path: polling is not activity), warns before the idle timeout, and offers
 * "stay signed in" (POST keep-alive) or "sign out" (POST logout). Mouse movement or scrolling
 * never extends the session by itself.
 *
 * <body data-session-status="/auth/session/" data-session-keepalive="/auth/session/keepalive/"
 *       data-session-logout="/auth/logout/" data-login-url="/login/">
 * {% csrf_token %} must be present in the page (the CSRF cookie may be HttpOnly).
 */
(function () {
  "use strict";
  const cfg = document.body.dataset;
  if (!cfg.sessionStatus) return;
  const WARN_BEFORE = 120; // seconds
  const POLL_EVERY = 30000; // ms
  let dialog = null;

  function csrfToken() {
    const input = document.querySelector("input[name=csrfmiddlewaretoken]");
    return input ? input.value : "";
  }

  function post(url) {
    return fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "X-CSRFToken": csrfToken(), "Accept": "application/json" },
    });
  }

  function expired() {
    window.location.assign(cfg.loginUrl + "?next=" + encodeURIComponent(window.location.pathname));
  }

  function closeDialog() {
    if (dialog) { dialog.remove(); dialog = null; }
  }

  function showDialog(seconds) {
    if (!dialog) {
      dialog = document.createElement("div");
      dialog.setAttribute("role", "alertdialog");
      dialog.setAttribute("aria-live", "assertive");
      const text = document.createElement("p");
      const stay = document.createElement("button");
      const leave = document.createElement("button");
      stay.type = leave.type = "button";
      stay.textContent = "Rimani connesso";
      leave.textContent = "Esci";
      stay.addEventListener("click", () => post(cfg.sessionKeepalive).then((r) => (r.ok ? closeDialog() : expired())));
      // A real logout: the session is destroyed on the server, not just left behind.
      leave.addEventListener("click", () => post(cfg.sessionLogout).finally(expired));
      dialog.append(text, stay, leave);
      document.body.append(dialog);
      stay.focus();
    }
    dialog.querySelector("p").textContent = "La sessione scade tra " + seconds + " secondi.";
  }

  async function poll() {
    let response;
    try {
      response = await fetch(cfg.sessionStatus, { credentials: "same-origin", headers: { "Accept": "application/json" } });
    } catch (e) {
      return; // network error: try again at the next poll
    }
    if (response.status === 401) return expired();
    if (!response.ok) return;
    const state = await response.json();
    const left = Math.min(state.idle_remaining, state.absolute_remaining);
    if (left <= 0) return expired();
    if (left <= WARN_BEFORE) showDialog(left); else closeDialog();
  }

  poll();
  setInterval(poll, POLL_EVERY);
})();
