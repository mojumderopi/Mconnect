"use strict";

const status = document.getElementById("status");
const devicesNode = document.getElementById("devices");
const deviceSelect = document.getElementById("device-select");
const processBody = document.getElementById("process-body");
const processResult = document.getElementById("process-result");
const threshold = document.getElementById("trim-threshold");
const thresholdOutput = document.getElementById("threshold-output");
let token = "";
let devices = [];

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const index = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / (1024 ** index)).toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
}

function escapeText(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (token) headers.set("X-PC-Hub-Token", token);
  if (options.body) headers.set("Content-Type", "application/json");
  const response = await fetch(path, {
    ...options,
    credentials: "same-origin",
    cache: "no-store",
    headers
  });
  if (!response.ok) throw new Error(`Request failed (${response.status})`);
  if (response.status === 204) return null;
  return response.json();
}

function renderDevices(items) {
  devices = items;
  devicesNode.replaceChildren();
  deviceSelect.replaceChildren();

  for (const device of items) {
    const used = Number(device.ram_used_bytes || 0);
    const total = Number(device.ram_total_bytes || 0);
    const percent = total > 0 ? Math.min(100, Math.round(used * 100 / total)) : 0;
    const card = document.createElement("article");
    card.className = `device-card${device.online ? "" : " offline"}`;
    card.innerHTML = `
      <div class="device-meta">
        <strong>${escapeText(device.name || device.id)}</strong>
        <span class="badge">${device.online ? "Online" : "Offline"}</span>
      </div>
      <div class="ram-label"><span>RAM</span><span>${formatBytes(used)} / ${formatBytes(total)}</span></div>
      <div class="ram-track" aria-label="${percent}% RAM used"><div class="ram-bar" style="width:${percent}%"></div></div>`;
    devicesNode.append(card);

    const option = document.createElement("option");
    option.value = device.id;
    option.textContent = device.name || device.id;
    deviceSelect.append(option);
  }
}

async function refreshDevices() {
  const result = await api("/api/devices");
  renderDevices(result.devices || []);
  await refreshProcesses();
}

function processItems(result) {
  if (Array.isArray(result)) return result;
  if (Array.isArray(result.data)) return result.data;
  if (result.Data && Array.isArray(result.Data)) return result.Data;
  return [];
}

async function refreshProcesses() {
  const deviceId = deviceSelect.value;
  if (!deviceId) return;
  processBody.replaceChildren();
  const device = devices.find((item) => item.id === deviceId);
  if (!device || !device.online) {
    processResult.textContent = "Device is offline.";
    return;
  }
  try {
    const result = await api(`/api/devices/${encodeURIComponent(deviceId)}/processes`);
    const processes = processItems(result).slice().sort((a, b) =>
      Number(b.memory_bytes || 0) - Number(a.memory_bytes || 0));
    for (const process of processes.slice(0, 50)) {
      const row = document.createElement("tr");
      const name = process.name || "Unknown";
      row.innerHTML = `
        <td>${escapeText(name)}</td>
        <td>${Number(process.pid || 0)}</td>
        <td>${formatBytes(Number(process.memory_bytes || 0))}</td>
        <td>
          <button type="button" class="trim" data-pid="${Number(process.pid || 0)}">Trim</button>
          ${process.protected ? "" : `<button type="button" class="danger end" data-pid="${Number(process.pid || 0)}" data-start="${Number(process.start_time_unix_ms || 0)}" data-name="${escapeText(name)}">End</button>`}
        </td>`;
      processBody.append(row);
    }
    processResult.textContent = `${processes.length} processes`;
  } catch (error) {
    processResult.textContent = error.message;
  }
}

async function trimProcess(pid) {
  const deviceId = deviceSelect.value;
  const result = await api(`/api/devices/${encodeURIComponent(deviceId)}/trim`, {
    method: "POST",
    body: JSON.stringify({ process_id: pid, confirmed: true })
  });
  const data = result.data || result.Data || {};
  processResult.textContent = `Trim result: ${formatBytes(Number(data.before || 0))} -> ${formatBytes(Number(data.after || 0))}`;
  await refreshProcesses();
}

async function endProcess(pid, startTime, name) {
  const deviceId = deviceSelect.value;
  if (!window.confirm(`End "${name}" on ${deviceId}?`)) return;
  await api(`/api/devices/${encodeURIComponent(deviceId)}/kill`, {
    method: "POST",
    body: JSON.stringify({
      process_id: pid,
      start_time_unix_ms: startTime,
      confirmed: true
    })
  });
  processResult.textContent = `Ended ${name}`;
  await refreshProcesses();
}

processBody.addEventListener("click", async (event) => {
  const button = event.target.closest("button");
  if (!button) return;
  try {
    if (button.classList.contains("trim")) {
      await trimProcess(Number(button.dataset.pid));
    } else if (button.classList.contains("end")) {
      await endProcess(
        Number(button.dataset.pid),
        Number(button.dataset.start),
        button.dataset.name
      );
    }
  } catch (error) {
    processResult.textContent = error.message;
  }
});

threshold.addEventListener("input", () => {
  thresholdOutput.value = `${threshold.value}%`;
});

deviceSelect.addEventListener("change", refreshProcesses);
document.getElementById("refresh-button").addEventListener("click", refreshDevices);

document.getElementById("save-settings").addEventListener("click", async () => {
  try {
    await api("/api/trim-settings", {
      method: "POST",
      body: JSON.stringify({
        enabled: document.getElementById("auto-trim").checked,
        threshold_percent: Number(threshold.value)
      })
    });
    processResult.textContent = "Automatic trim settings saved";
  } catch (error) {
    processResult.textContent = error.message;
  }
});

const searchForm = document.getElementById("search-form");
const searchQuery = document.getElementById("search-query");
const searchType = document.getElementById("search-type");
const searchDevice = document.getElementById("search-device");
const searchBody = document.getElementById("search-body");
const searchResult = document.getElementById("search-result");

function syncSearchDevices(items) {
  searchDevice.replaceChildren();
  const all = document.createElement("option");
  all.value = "";
  all.textContent = "All devices";
  searchDevice.append(all);
  for (const device of items) {
    const option = document.createElement("option");
    option.value = device.id;
    option.textContent = device.name || device.id;
    searchDevice.append(option);
  }
}

async function runSearch(event) {
  if (event) event.preventDefault();
  const params = new URLSearchParams();
  if (searchQuery.value) params.set("q", searchQuery.value);
  if (searchType.value) params.set("type", searchType.value);
  if (searchDevice.value) params.set("device", searchDevice.value);
  try {
    const result = await api(`/api/search?${params.toString()}`);
    const records = Array.isArray(result.results) ? result.results : [];
    searchBody.replaceChildren();
    for (const record of records.slice(0, 500)) {
      const row = document.createElement("tr");
      row.innerHTML = `
        <td>${escapeText(record.name || "")}</td>
        <td>${escapeText(record.device_id || "")}${record.offline ? '<span class="offline-label">Offline</span>' : ""}</td>
        <td>${escapeText(record.file_type || "")}</td>
        <td>${formatBytes(Number(record.size_bytes || 0))}</td>`;
      searchBody.append(row);
    }
    searchResult.textContent = `${records.length} result${records.length === 1 ? "" : "s"}`;
  } catch (error) {
    searchResult.textContent = error.message;
  }
}

searchForm.addEventListener("submit", runSearch);

(async () => {
  try {
    const session = await api("/api/session");
    token = session.token;
    await refreshDevices();
    syncSearchDevices(devices);
    status.textContent = "Connected";
  } catch (error) {
    status.textContent = error.message || "Unavailable";
  }
})();
