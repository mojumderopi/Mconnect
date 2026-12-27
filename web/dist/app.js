"use strict";

(async () => {
  const status = document.getElementById("status");
  try {
    const session = await fetch("/api/session", {
      credentials: "same-origin",
      cache: "no-store"
    });
    if (!session.ok) {
      throw new Error("Sign-in failed");
    }
    const result = await session.json();
    const devices = await fetch("/api/devices", {
      credentials: "same-origin",
      cache: "no-store",
      headers: { "X-PC-Hub-Token": result.token }
    });
    if (!devices.ok) {
      throw new Error("Unable to reach PC Hub");
    }
    status.textContent = "Connected";
  } catch (error) {
    status.textContent = error.message || "Unavailable";
  }
})();
