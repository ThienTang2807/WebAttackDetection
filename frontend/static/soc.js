"use strict";
// Mọi dữ liệu từ server chỉ được gán bằng textContent: payload tấn công không thể chạy trong dashboard.
const $ = id => document.getElementById(id);
const el = (tag, text, cls) => { const n = document.createElement(tag); n.textContent = text ?? ""; if (cls) n.className = cls; return n; };
const csrf = document.querySelector("meta[name=csrf]").content;
const SAMPLES = [
  ["Chọn mẫu", ""],
  ["SQLi cơ bản", "' OR 1=1 --"],
  ["SQLi mã hóa URL 2 lớp", "%2527%2520UNION%2520SELECT%2520null%252Cuser%2528%2529--"],
  ["SQLi chèn comment", "1 UN/**/ION SEL/**/ECT null,version()"],
  ["SQLi Base64", "JyBPUiAxPTEtLQ=="],
  ["Reflected XSS", "<script>alert(document.cookie)</script>"],
  ["XSS HTML entity", "&#60;img src=x onerror=alert(1)&#62;"],
  ["Command Injection", "; cat /etc/passwd"],
  ["Path Traversal", "../../../../etc/passwd"],
  ["SSTI", "{{7*7}}"],
  ["XXE", '<!DOCTYPE d [<!ENTITY x SYSTEM "file:///etc/passwd">]><d>&x;</d>'],
  ["Traffic bình thường", "I'm looking for a men's jacket, size L"],
];
SAMPLES.forEach(([name, value]) => $("sample").add(new Option(name, value)));
$("sample").onchange = e => { $("payload").value = e.target.value; };

async function call(url, data) {
  const res = await fetch(url, data ? {method: "POST", headers: {"Content-Type": "application/json", "X-CSRF-Token": csrf}, body: JSON.stringify(data)} : {});
  const json = await res.json().catch(() => ({error: "Phản hồi không hợp lệ (HTTP " + res.status + ")"}));
  return {status: res.status, json};
}
const percent = v => v == null ? "không có" : (100 * v).toFixed(2) + "%";
const LABELS = ["Benign", "SQLi", "XSS", "CMDi", "PathTraversal", "SSTI", "XXE"];
const COLORS = ["#3fd0a8", "#ff5d6c", "#f5b84a", "#b58cff", "#4da3ff", "#ff8fd0", "#c9d65a"];
const STATUS = {open: "Đang mở", reviewed: "Đã xem", resolved: "Đã xử lý", false_positive: "Báo nhầm", not_applicable: "Không áp dụng"};
let timer;
function toast(text) { $("toast").textContent = text; $("toast").hidden = false; clearTimeout(timer); timer = setTimeout(() => $("toast").hidden = true, 4000); }

document.querySelectorAll("nav button").forEach(b => b.onclick = () => {
  document.querySelectorAll("nav button").forEach(o => { o.setAttribute("aria-pressed", o === b); $(o.dataset.tab).hidden = o !== b; });
  if (b.dataset.tab === "soc") refresh();
});

function highlight(text, tokens) {
  const hot = Array(text.length).fill(false);
  tokens.forEach(t => hot.fill(true, t.start, Math.min(t.end, text.length)));
  // Server đếm theo ký tự Unicode (Python), nên tách bằng Array.from.
  const chars = Array.from(text), out = [];
  for (let i = 0, j; i < chars.length; i = j) {
    for (j = i; j < chars.length && !!hot[j] === !!hot[i]; j++);
    out.push(el(hot[i] ? "mark" : "span", chars.slice(i, j).join("")));
  }
  $("evidence").replaceChildren(...out);
}

$("run").onclick = async () => {
  const {status, json: r} = await call("/ui/analyze", {payload: $("payload").value, src_ip: $("ip").value});
  if (status !== 200) return toast(r.error);
  $("result").hidden = false;
  $("verdict").textContent = `${r.action}: ${r.label}`; $("verdict").className = r.action;
  $("meta").textContent = `Mức độ ${r.severity}, rủi ro ${r.risk_score}/100, tin cậy nhãn ${percent(r.confidence)}, xác suất tấn công ${percent(r.attack_probability)}, nguồn ${r.detection_source}. Kỹ thuật: ${r.matched_techniques.join(", ") || "không có"}. Phát hiện ${r.inference_time_ms} ms, giải thích ${r.explanation_time_ms} ms.`;
  $("trace").replaceChildren(el("li", "Gốc: " + $("payload").value), ...r.trace.map(s => el("li", `Lớp ${s.round}, ${s.decoder}: ${s.output}`)), el("li", "Chuẩn hóa: " + r.normalized_payload));
  highlight(r.normalized_payload, r.highlighted_tokens);
  if (r.action === "Blocked") toast(`Đã chặn ${r.label} (${r.severity})`);
};

const randomIp = "198.51.100." + (1 + Math.floor(Math.random() * 254));
async function shop(action, data) {
  const {status, json: r} = await call("/ui/shop/" + action, {...data, src_ip: randomIp});
  const blocked = status === 403;
  $("shopout").className = blocked ? "Blocked" : "";
  $("shopout").textContent = blocked ? `403: AI-WAF đã chặn trường "${r.field}" (${r.label}, ${r.severity}). Mã sự cố ${r.request_id}` : r.message || r.error;
  if (blocked) { toast(`Cảnh báo SOC: ${r.label} từ ${randomIp}`); refresh(); }
}
$("search").onclick = () => shop("search", {q: $("q").value});
$("signin").onclick = () => shop("login", {username: $("user").value, password: $("pass").value});

let events = [];
const charts = {};
function draw(id, type, labels, datasets, extra = {}) {
  if (charts[id]) { charts[id].data = {labels, datasets}; return charts[id].update(); }
  charts[id] = new Chart($(id), {type, data: {labels, datasets}, options: {maintainAspectRatio: false, animation: false, ...extra}});
}
Chart.defaults.color = "#dbe4f3"; Chart.defaults.borderColor = "#2a3b5c";
const count = (list, key) => list.reduce((m, e) => m.set(key(e), (m.get(key(e)) || 0) + 1), new Map());
const filtered = () => events.filter(e => !$("sev").value || e.severity === $("sev").value);

function render() {
  const attacks = events.filter(e => e.label !== "Benign");
  $("kpi").textContent = `${events.length} request, ${attacks.length} bị gắn cờ (${events.length ? (100 * attacks.length / events.length).toFixed(1) : 0}%), ${events.filter(e => e.action === "Blocked").length} bị chặn.`;
  const minutes = [...new Set(events.map(e => e.created_at.slice(0, 16)))].sort().slice(-20);
  const rate = minutes.map(m => { const all = events.filter(e => e.created_at.startsWith(m)); return 100 * all.filter(e => e.label !== "Benign").length / all.length; });
  draw("timeline", "line", minutes.map(m => m.slice(11)), [{label: "Tỷ lệ tấn công theo phút (%)", data: rate, borderColor: "#ff5d6c"}]);
  const byClass = count(events, e => e.label);
  draw("classes", "doughnut", LABELS, [{data: LABELS.map(n => byClass.get(n) || 0), backgroundColor: COLORS}]);
  const top = [...count(attacks, e => e.src_ip || "?")].sort((a, b) => b[1] - a[1]).slice(0, 5);
  draw("ips", "bar", top.map(t => t[0]), [{label: "Top IP tấn công", data: top.map(t => t[1]), backgroundColor: "#f5b84a"}], {indexAxis: "y"});
  $("rows").replaceChildren(...filtered().slice(0, 100).map(e => {
    const tr = el("tr");
    [e.created_at, e.src_ip, e.endpoint, e.label, e.severity, e.risk_score].forEach(v => tr.append(el("td", v)));
    const open = el("button", "Chi tiết", "btn-small");
    open.onclick = () => showDetail(e.id);
    const last = el("td"); last.append(open);
    tr.append(el("td", e.action, e.action), el("td", e.payload), el("td", STATUS[e.alert_status] || e.alert_status), last);
    return tr;
  }));
}
async function refresh() {
  const {status, json} = await call("/ui/events");
  if (status !== 200) return toast(json.error);
  events = json.events; render();
  const grouped = await call("/ui/incidents");
  if (grouped.status === 200) renderIncidents(grouped.json.incidents);
}

function renderIncidents(list) {
  $("incidents").replaceChildren(...list.map(i => {
    const tr = el("tr");
    [i.incident_id, `${i.ip} (${i.ip_basis})`, i.started_at, i.last_seen, i.count, i.severity, i.max_risk_score, i.labels.join(", ")]
      .forEach(v => tr.append(el("td", v)));
    const cell = el("td");
    i.event_ids.forEach(id => { const b = el("button", "#" + id, "btn-small"); b.onclick = () => showDetail(id); cell.append(b); });
    tr.append(cell);
    return tr;
  }));
}

let selected = null;
async function showDetail(id) {
  const {status, json} = await call("/ui/events/" + id);
  if (status !== 200) return toast(json.error);
  const {event: e, reason, trace, playbook} = json;
  selected = e.id;
  $("detail").hidden = false;
  $("d-title").textContent = `Sự kiện #${e.id}: ${e.label} (${e.action || "-"})`;
  $("d-meta").textContent = `${e.created_at} · IP ${e.src_ip || "?"} · ${e.endpoint || "-"} · Mức ${e.severity || "-"}, rủi ro ${e.risk_score ?? "-"}/100 · Tin cậy nhãn ${percent(e.confidence)} · Xác suất tấn công ${percent(e.attack_probability)} · Trạng thái: ${STATUS[e.alert_status] || e.alert_status}`;
  $("d-reason").textContent = reason;
  $("d-trace").replaceChildren(el("li", "Payload đã lưu (đã che bí mật): " + e.payload),
    ...trace.map(s => el("li", `Lớp ${s.round}, ${s.decoder}: ${s.output}`)),
    ...(trace.length ? [] : [el("li", "Không có lớp mã hóa nào cần giải.")]));
  $("d-mitre").textContent = playbook
    ? `${playbook.cwe} · MITRE ATT&CK: ${playbook.mitre.map(m => `${m.id} ${m.name}`).join("; ")}`
    : e.label === "Benign" ? "Không áp dụng cho request bình thường." : "Chưa có playbook cho loại này.";
  $("d-steps").replaceChildren(...(playbook ? playbook.steps : []).map(s => el("li", s)));
  const allowed = {reviewed: ["open"], resolved: ["open", "reviewed"], false_positive: ["open", "reviewed"]};
  document.querySelectorAll("#d-actions button[data-status]").forEach(b => b.disabled = !allowed[b.dataset.status].includes(e.alert_status));
  $("detail").scrollIntoView({block: "nearest"});
}
document.querySelectorAll("#d-actions button[data-status]").forEach(b => b.onclick = async () => {
  const {status, json} = await call(`/ui/events/${selected}/status`, {alert_status: b.dataset.status});
  if (status !== 200) toast(json.error);
  await showDetail(selected);
  refresh();
});
$("d-close").onclick = () => { $("detail").hidden = true; };
$("sev").onchange = render;

function download(name, type, text) {
  const a = el("a"); a.href = URL.createObjectURL(new Blob([text], {type})); a.download = name; a.click(); URL.revokeObjectURL(a.href);
}
$("json").onclick = () => download("soc_report.json", "application/json", JSON.stringify(filtered(), null, 2));
$("csv").onclick = () => {
  const keys = ["created_at", "src_ip", "endpoint", "label", "confidence", "attack_probability", "severity", "risk_score", "action", "alert_status", "payload"];
  // Chống CSV/Formula injection: ô bắt đầu bằng = + - @ được thêm dấu nháy.
  const cell = v => { let s = String(v ?? ""); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return `"${s.replaceAll('"', '""')}"`; };
  download("soc_report.csv", "text/csv", "\ufeff" + [keys, ...filtered().map(e => keys.map(k => e[k]))].map(r => r.map(cell).join(",")).join("\n"));
};
setInterval(() => { if (!$("soc").hidden) refresh(); }, 3000);

// Liên kết từ trang Lịch sử: /?event=<id>
const wanted = Number(new URLSearchParams(location.search).get("event"));
if (wanted) { document.querySelector('nav button[data-tab="soc"]').click(); showDetail(wanted); }
