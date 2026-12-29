"use strict";

const photoPageSize = 48;
const shortProcessList = 10;
const moduleChips = 16;
const highMemoryPercent = 85;
const imageTypes = new Set(["jpg", "jpeg", "png", "gif", "webp"]);
const thumbnailTypes = new Set([...imageTypes, "heic", "heif", "mp4", "mov", "mkv"]);
const textTypes = new Set(["txt", "md", "log", "csv", "json", "ini", "yaml", "yml"]);
const $ = (id) => document.getElementById(id);

let token = sessionStorage.getItem("token") || "";
let devices = [];
let photoOffset = 0;
let photoRun = 0;
let allProcesses = false;
let photoURLs = [];
let previewURL = "";

// File names come from other PCs: they are only ever set as text, and characters
// that reorder or hide text are made visible.
function safeText(value) {
  return String(value ?? "").replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, "\ufffd");
}

function element(tag, properties = {}, ...children) {
  const node = Object.assign(document.createElement(tag), properties);
  node.append(...children);
  return node;
}

function button(label, action, className = "") {
  const node = element("button", { type: "button", textContent: label, className });
  node.addEventListener("click", action);
  return node;
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const index = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / (1024 ** index)).toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
}

async function request(path, options = {}) {
  const headers = new Headers();
  if (token) headers.set("X-PC-Hub-Token", token);
  if (options.body) headers.set("Content-Type", "application/json");
  const response = await fetch(path, { ...options, credentials: "same-origin", cache: "no-store", headers });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    const code = body.error?.code;
    if (code === "session_denied") signedOut();
    const error = new Error((typeof code === "string" ? code : body.error || `error ${response.status}`).replaceAll("_", " "));
    throw error;
  }
  return response;
}

const api = async (path, options) => (await request(path, options)).json();
const post = (path, body) => api(path, { method: "POST", body: JSON.stringify(body) });
const devicePath = (id, route) => `/api/devices/${encodeURIComponent(id)}/${route}`;
const filePath = (record, route) => `${devicePath(record.device_id, route)}?id=${encodeURIComponent(record.id)}`;

// report runs an action and shows its result or error in a status line.
async function report(node, action) {
  try {
    const message = await action();
    if (message === undefined) return;
    node.textContent = message;
    node.classList.remove("error");
  } catch (error) {
    node.textContent = error.message;
    node.classList.add("error");
  }
}

function signedOut() {
  token = "";
  sessionStorage.removeItem("token");
  $("status").textContent = "Signed out. Open PC Hub from the Start menu to sign in.";
}

const deviceName = (id) => safeText(devices.find((device) => device.id === id)?.name || id);

function pcLabel(id, offline) {
  return element("span", {
    className: `pc-label${offline ? " offline" : ""}`,
    textContent: deviceName(id),
    title: offline ? "This PC is offline" : ""
  });
}

function cell(className, ...children) {
  const node = element("td", { className }, ...children);
  node.setAttribute("role", "cell");
  return node;
}

function row(...cells) {
  const node = element("tr", {}, ...cells);
  node.setAttribute("role", "row");
  return node;
}

// memoryModule draws memory use as a RAM stick whose chips fill up.
function memoryModule(percent) {
  const used = percent > 0 ? Math.max(1, Math.round(percent * moduleChips / 100)) : 0;
  const chips = Array.from({ length: moduleChips }, (_, index) =>
    element("span", { className: index < used ? "chip used" : "chip" }));
  const node = element("div", { className: "module" },
    element("div", { className: "chips" }, ...chips),
    element("div", { className: "contacts" }));
  node.setAttribute("aria-hidden", "true");
  return node;
}

function deviceSlot(device) {
  const slot = element("article", { className: "slot" });
  const heading = (state) => element("div", {},
    element("h3", { textContent: safeText(device.name) }),
    element("p", { className: "state", textContent: state }));
  if (device.online) {
    const percent = device.ram_total_bytes > 0 ? Math.min(100, Math.round(device.ram_used_bytes * 100 / device.ram_total_bytes)) : 0;
    slot.classList.toggle("high", percent >= highMemoryPercent);
    slot.append(heading(`CPU ${device.cpu_percent}%`), memoryModule(percent),
      element("div", { className: "figure" },
        element("strong", { textContent: `${percent}%` }),
        element("span", { textContent: `${formatBytes(device.ram_used_bytes)} of ${formatBytes(device.ram_total_bytes)}` })));
    return slot;
  }
  const seen = device.last_seen_unix_ms
    ? `Last seen ${new Date(device.last_seen_unix_ms).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}`
    : "Not seen yet";
  slot.append(heading("Offline"), element("p", { className: "empty", textContent: seen }));
  if (device.macs?.length) {
    const wake = button("Wake", () => report($("status"), async () => {
      await post(devicePath(device.id, "wake"), {});
      return `Wake-up signal sent to ${safeText(device.name)}. It can take a minute.`;
    }));
    wake.dataset.wake = device.id;
    wake.setAttribute("aria-label", `Wake ${safeText(device.name)}`);
    slot.append(wake);
  }
  return slot;
}

function fillDevices(select, withAll) {
  const chosen = select.value;
  const options = devices.map((device) => new Option(safeText(device.name), device.id));
  if (withAll) options.unshift(new Option("All PCs", ""));
  select.replaceChildren(...options);
  if (options.some((option) => option.value === chosen)) select.value = chosen;
}

async function refreshDevices() {
  const known = devices.map((device) => device.id).join("\n");
  const result = await api("/api/devices");
  devices = result.devices || [];
  // The list is redrawn every few seconds: keep keyboard focus on a Wake button.
  const focused = document.activeElement?.dataset.wake;
  $("devices").replaceChildren(...devices.map(deviceSlot));
  if (focused) [...$("devices").querySelectorAll("button")].find((node) => node.dataset.wake === focused)?.focus();
  if (devices.map((device) => device.id).join("\n") !== known) {
    fillDevices($("device-select"), false);
    fillDevices($("search-device"), true);
    fillDevices($("photo-device"), true);
  }
  return result.scan_paused
    ? "Connected. Indexing is paused until this PC is plugged in and not busy."
    : "Connected";
}

function processRow(process, deviceId, pcName) {
  const name = safeText(process.name || "Unknown");
  const actions = cell("actions");
  if (process.protected) {
    actions.classList.add("note");
    actions.textContent = "Protected";
  } else {
    actions.append(
      button("Trim", () => report($("process-result"), async () => {
        const { data } = await post(devicePath(deviceId, "trim"), { process_id: process.pid, confirmed: true });
        await refreshProcesses();
        return `Trimmed ${name} on ${pcName}: ${formatBytes(data?.before)} to ${formatBytes(data?.after)}`;
      }), "quiet"),
      button("End", () => report($("process-result"), async () => {
        if (!window.confirm(`End "${name}" (PID ${process.pid}) on ${pcName}? Unsaved work in it is lost.`)) return undefined;
        await post(devicePath(deviceId, "kill"), {
          process_id: process.pid, start_time_unix_ms: process.start_time_unix_ms, confirmed: true
        });
        await refreshProcesses();
        return `Ended ${name} on ${pcName}`;
      }), "quiet danger"));
  }
  return row(cell("name", name), cell("number", process.pid), cell("number", formatBytes(process.memory_bytes)), actions);
}

async function refreshProcesses() {
  const deviceId = $("device-select").value;
  const device = devices.find((item) => item.id === deviceId);
  $("process-body").replaceChildren();
  $("process-more").hidden = true;
  if (!device?.online) return "This PC is offline";
  const processes = (await api(devicePath(deviceId, "processes"))).data || [];
  if ($("device-select").value !== deviceId) return undefined;
  processes.sort((a, b) => b.memory_bytes - a.memory_bytes);
  const available = Math.min(50, processes.length);
  const shown = allProcesses ? available : Math.min(shortProcessList, available);
  $("process-body").replaceChildren(...processes.slice(0, shown).map((item) => processRow(item, deviceId, safeText(device.name))));
  $("process-more").hidden = available <= shortProcessList;
  $("process-more").textContent = allProcesses ? `Show top ${shortProcessList}` : `Show top ${available}`;
  return `Top ${shown} of ${processes.length} processes`;
}

async function download(record) {
  // The browser's own downloader handles large files and resuming, but cannot
  // send the token, so it gets a ticket for this one file.
  const { ticket } = await api(filePath(record, "ticket"));
  const link = element("a", { href: `${filePath(record, "file")}&ticket=${encodeURIComponent(ticket)}`, download: "" });
  document.body.append(link);
  link.click();
  link.remove();
  return `Downloading ${safeText(record.name)}`;
}

function closePreview() {
  $("preview-body").replaceChildren();
  if (previewURL) URL.revokeObjectURL(previewURL);
  previewURL = "";
}

async function preview(record) {
  const response = await request(`${filePath(record, "file")}&preview=1`);
  closePreview();
  if (textTypes.has(record.file_type)) {
    $("preview-body").append(element("pre", { textContent: await response.text() }));
  } else {
    previewURL = URL.createObjectURL(await response.blob());
    $("preview-body").append(element("img", { src: previewURL, alt: safeText(record.name) }));
  }
  $("preview-title").textContent = safeText(record.name);
  if (!$("preview").open) $("preview").showModal();
}

const canPreview = (record) => imageTypes.has(record.file_type) || textTypes.has(record.file_type);

function searchRow(record) {
  const result = $("search-result");
  const name = cell("name", safeText(record.name));
  name.title = safeText(record.path);
  const device = cell("", pcLabel(record.device_id, record.offline));
  if (record.offline) device.append(" Offline");
  const actions = cell("actions");
  if (!record.offline) {
    if (canPreview(record)) actions.append(button("Preview", () => report(result, () => preview(record)), "quiet"));
    actions.append(button("Download", () => report(result, () => download(record)), "quiet"));
  }
  actions.append(button("Copy path", () => report(result, async () => {
    await navigator.clipboard.writeText(record.path);
    return `Copied the path on ${deviceName(record.device_id)}`;
  }), "quiet"));
  return row(name, device, cell("", safeText(record.file_type)), cell("number", formatBytes(record.size_bytes)), actions);
}

async function runSearch() {
  const params = new URLSearchParams({
    q: $("search-query").value, type: $("search-type").value.trim(), device: $("search-device").value
  });
  const records = (await api(`/api/search?${params}`)).results || [];
  $("search-body").replaceChildren(...records.map(searchRow));
  $("search-table").hidden = records.length === 0;
  if (records.length === 500) return "First 500 results. Narrow the search to see others.";
  return `${records.length} result${records.length === 1 ? "" : "s"}`;
}

function photoTile(record) {
  const placeholder = element("span", { className: "placeholder", textContent: safeText(record.file_type) });
  const viewable = imageTypes.has(record.file_type);
  const tile = button("", () => report($("photo-result"), () => {
    if (record.offline) return `${deviceName(record.device_id)} is offline`;
    return viewable ? preview(record) : download(record);
  }), "photo");
  tile.title = `${safeText(record.name)} on ${deviceName(record.device_id)}${viewable ? "" : " (download)"}`;
  tile.append(placeholder, pcLabel(record.device_id, record.offline), element("span", { className: "name", textContent: safeText(record.name) }));
  // These download instead of opening, so their picture says what they are.
  if (!viewable && thumbnailTypes.has(record.file_type)) tile.append(element("span", { className: "kind", textContent: safeText(record.file_type) }));
  return { record, tile, placeholder };
}

async function loadThumbnails(tiles, run) {
  const waiting = tiles.filter(({ record }) => thumbnailTypes.has(record.file_type));
  const worker = async () => {
    for (let item = waiting.shift(); item && run === photoRun; item = waiting.shift()) {
      try {
        const blob = await (await request(filePath(item.record, "thumb"))).blob();
        if (run !== photoRun) return;
        const url = URL.createObjectURL(blob);
        photoURLs.push(url);
        item.placeholder.replaceWith(element("img", { src: url, alt: "" }));
      } catch {
        // The placeholder stays for damaged images and PCs that are off.
      }
    }
  };
  await Promise.all(Array.from({ length: 6 }, worker));
}

async function showPhotos(offset) {
  const run = ++photoRun;
  const params = new URLSearchParams({
    type: "photo", device: $("photo-device").value, limit: photoPageSize + 1, offset
  });
  const records = (await api(`/api/search?${params}`)).results || [];
  if (run !== photoRun) return undefined;
  photoOffset = offset;
  photoURLs.forEach((url) => URL.revokeObjectURL(url));
  photoURLs = [];
  const tiles = records.slice(0, photoPageSize).map(photoTile);
  $("photo-grid").replaceChildren(...tiles.map(({ tile }) => tile));
  $("photo-previous").disabled = offset === 0;
  $("photo-next").disabled = records.length <= photoPageSize;
  loadThumbnails(tiles, run);
  return tiles.length ? `${offset + 1} to ${offset + tiles.length}` : "No photos or videos found";
}

async function loadSettings() {
  const settings = await api("/api/trim-settings");
  $("auto-trim").checked = settings.enabled;
  $("trim-threshold").value = settings.threshold_percent;
  $("threshold-output").value = `${settings.threshold_percent}%`;
}

$("preview").addEventListener("close", closePreview);
$("preview-close").addEventListener("click", () => $("preview").close());
$("search-form").addEventListener("submit", (event) => {
  event.preventDefault();
  report($("search-result"), runSearch);
});
$("photo-device").addEventListener("change", () => report($("photo-result"), () => showPhotos(0)));
$("photo-previous").addEventListener("click", () => report($("photo-result"), () => showPhotos(Math.max(0, photoOffset - photoPageSize))));
$("photo-next").addEventListener("click", () => report($("photo-result"), () => showPhotos(photoOffset + photoPageSize)));
$("device-select").addEventListener("change", () => report($("process-result"), refreshProcesses));
$("process-more").addEventListener("click", () => {
  allProcesses = !allProcesses;
  report($("process-result"), refreshProcesses);
});
$("refresh-button").addEventListener("click", () => report($("status"), loadAll));
$("trim-threshold").addEventListener("input", () => {
  $("threshold-output").value = `${$("trim-threshold").value}%`;
});
$("save-settings").addEventListener("click", () => report($("settings-result"), async () => {
  await post("/api/trim-settings", {
    enabled: $("auto-trim").checked, threshold_percent: Number($("trim-threshold").value)
  });
  return "Saved";
}));

async function loadAll() {
  const state = await refreshDevices();
  await Promise.all([
    report($("process-result"), refreshProcesses),
    report($("photo-result"), () => showPhotos(photoOffset)),
    report($("settings-result"), loadSettings)
  ]);
  return state;
}

report($("status"), async () => {
  const code = location.hash.slice(1);
  if (code) {
    history.replaceState(null, "", "/");
    token = (await post("/api/session", { code })).token;
    sessionStorage.setItem("token", token);
  }
  if (!token) {
    signedOut();
    return undefined;
  }
  const message = await loadAll();
  setInterval(() => {
    if (token && !document.hidden) report($("status"), refreshDevices);
  }, 10000);
  return message;
});
