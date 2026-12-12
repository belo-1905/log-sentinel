"""The single-page interface for log-sentinel (served on 127.0.0.1)."""

PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>log-sentinel</title>
<style>
  :root {
    --bg: #0a0e13; --panel: #111823; --panel-2: #16202d; --line: #22303f;
    --text: #e7eef6; --muted: #93a4b8; --accent: #3ddc97;
    --warn: #f5b642; --bad: #f2545b; --radius: 14px;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; background: var(--bg); color: var(--text); }
  body {
    font: 16px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    padding: clamp(16px, 4vw, 40px) clamp(14px, 4vw, 40px) 56px; -webkit-font-smoothing: antialiased;
  }
  .wrap { max-width: 920px; margin: 0 auto; }
  header { display: flex; flex-wrap: wrap; gap: 10px 14px; align-items: center; margin-bottom: 8px; }
  .mark { font-weight: 700; letter-spacing: -0.02em; font-size: clamp(20px, 4.6vw, 26px); }
  .mark span { color: var(--accent); }
  .badge { font-size: 12px; color: var(--muted); border: 1px solid var(--line);
           border-radius: 999px; padding: 3px 10px; background: var(--panel); }
  .lede { color: var(--muted); margin: 0 0 22px; max-width: 62ch; font-size: 15px; }
  .card { background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius);
          padding: clamp(14px, 3vw, 22px); }
  label.field { display: block; font-size: 13px; color: var(--muted); margin-bottom: 8px;
                letter-spacing: 0.04em; text-transform: uppercase; }
  textarea {
    width: 100%; min-height: 150px; resize: vertical; background: var(--bg); color: var(--text);
    border: 1px solid var(--line); border-radius: 10px; padding: 12px 14px;
    font: 13px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace;
  }
  textarea:focus, input:focus { outline: 2px solid rgba(61,220,151,0.4); outline-offset: 1px; }
  .actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
  button, .filebtn {
    font: inherit; font-size: 15px; border-radius: 10px; border: 1px solid var(--line);
    background: var(--panel-2); color: var(--text); padding: 11px 14px; cursor: pointer;
    display: inline-flex; align-items: center; justify-content: center;
  }
  button.primary { background: var(--accent); color: #04140d; border-color: var(--accent); font-weight: 600; }
  button:hover, .filebtn:hover { filter: brightness(1.08); }
  .filebtn input { display: none; }
  .verdict { display: flex; flex-wrap: wrap; align-items: baseline; gap: 10px; margin-top: 22px; }
  .verdict strong { font-size: clamp(19px, 4.6vw, 24px); letter-spacing: -0.01em; text-transform: capitalize; }
  .verdict .sub { color: var(--muted); font-size: 14px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(128px, 1fr)); gap: 10px; margin-top: 16px; }
  .stat { background: var(--panel-2); border: 1px solid var(--line); border-radius: 12px; padding: 12px 14px; }
  .stat dt { font-size: 12px; color: var(--muted); letter-spacing: 0.04em; text-transform: uppercase; margin: 0 0 4px; }
  .stat dd { margin: 0; font: 600 17px/1.3 ui-monospace, SFMono-Regular, Menlo, monospace; overflow-wrap: anywhere; }
  h2 { font-size: 13px; letter-spacing: 0.06em; text-transform: uppercase; color: var(--muted);
       margin: 26px 0 12px; font-weight: 600; }
  .finding { background: var(--panel); border: 1px solid var(--line); border-left: 3px solid var(--line);
             border-radius: 12px; padding: 14px 16px; margin-bottom: 10px; }
  .finding.high { border-left-color: var(--bad); }
  .finding.medium { border-left-color: var(--warn); }
  .finding.low { border-left-color: var(--accent); }
  .finding header { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin: 0; }
  .finding h3 { font-size: 16px; margin: 0; font-weight: 600; }
  .count { color: var(--muted); font: 600 13px ui-monospace, Menlo, monospace; margin-left: auto; }
  .chip { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; padding: 2px 8px;
          border-radius: 99px; border: 1px solid; }
  .chip.high { color: var(--bad); border-color: rgba(242,84,91,0.5); }
  .chip.medium { color: var(--warn); border-color: rgba(245,182,66,0.5); }
  .chip.low { color: var(--accent); border-color: rgba(61,220,151,0.5); }
  .finding p { margin: 8px 0 8px; color: var(--muted); font-size: 15px; }
  .finding ul { margin: 0; padding: 0; list-style: none; }
  .finding li { font: 12.5px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace; color: #b9c7d6;
                background: var(--bg); border: 1px solid var(--line); border-radius: 8px;
                padding: 8px 10px; margin-bottom: 6px; overflow-wrap: anywhere; }
  .empty { color: var(--muted); }
  .hidden { display: none !important; }
  footer { margin-top: 30px; color: var(--muted); font-size: 13px; line-height: 1.6;
           border-top: 1px solid var(--line); padding-top: 16px; }
  footer strong { color: var(--text); font-weight: 600; }
  @media (max-width: 520px) {
    .actions button, .actions .filebtn { flex: 1 1 100%; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="mark">log<span>sentinel</span></div>
    <div class="badge">Defensive tool &middot; educational use only</div>
  </header>
  <p class="lede">Paste an SSH auth log or a web access log and read back what it says about the traffic: brute force, username guessing, a login that succeeded right after failures, scanners, injection attempts and sensitive-path probing. Everything runs locally; nothing is uploaded.</p>

  <section class="card">
    <label class="field" for="log">Log content</label>
    <textarea id="log" spellcheck="false" placeholder="Paste lines from /var/log/auth.log, an nginx access log, or drop a file below"></textarea>
    <div class="actions">
      <label class="filebtn">Choose a file<input id="file" type="file" accept=".log,.txt,text/plain"></label>
      <button id="sample" type="button">Load sample</button>
      <button id="run" class="primary" type="button">Analyse</button>
    </div>
    <div id="out" class="hidden">
      <div class="verdict"><strong id="verdict"></strong><span class="sub" id="sub"></span></div>
      <dl class="grid" id="stats"></dl>
      <h2>Findings</h2>
      <div id="findings"></div>
    </div>
  </section>

  <footer>
    <strong>For educational and defensive use only.</strong> Review logs from systems you own or are authorised to assess. This tool only reads the text you give it: it never connects to a host, blocks an address or changes a system. Findings are leads for a human to confirm, not proof of compromise.
  </footer>
</div>
<script>
const $ = (id) => document.getElementById(id);
const COLORS = { high: "#f2545b", medium: "#f5b642", low: "#3ddc97", none: "#93a4b8" };

$("file").onchange = (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => { $("log").value = reader.result; analyse(); };
  reader.readAsText(file);
};

$("sample").onclick = async () => {
  const res = await fetch("/api/sample");
  if (res.ok) { $("log").value = await res.text(); analyse(); }
};

function statCard(dt, dd) {
  return `<div class="stat"><dt>${dt}</dt><dd>${dd}</dd></div>`;
}

function render(result) {
  const tone = result.high ? "high" : result.medium ? "medium" : result.findings.length ? "low" : "none";
  $("verdict").textContent = result.verdict;
  $("verdict").style.color = COLORS[tone];
  $("sub").textContent = `${result.stats.lines} lines, ${result.stats.format} format`;

  const stats = result.stats;
  const wanted = ["failed_logins", "successful_logins", "requests", "clients"];
  $("stats").innerHTML = wanted.filter((k) => stats[k] !== undefined)
    .map((k) => statCard(k.replace("_", " "), stats[k])).join("");

  $("findings").innerHTML = result.findings.length
    ? result.findings.map((f) => `
      <article class="finding ${f.severity}">
        <header>
          <span class="chip ${f.severity}">${f.severity}</span>
          <h3>${f.title}</h3>
          <span class="count">x${f.count}</span>
        </header>
        <p>${f.detail}</p>
        <ul>${f.evidence.map((line) => `<li>${line.replace(/[<>&]/g, (c) => ({"<":"&lt;",">":"&gt;","&":"&amp;"}[c]))}</li>`).join("")}</ul>
      </article>`).join("")
    : '<p class="empty">No indicators matched. That is not proof of safety: these are heuristics over the lines you provided.</p>';
  $("out").classList.remove("hidden");
}

async function analyse() {
  const log = $("log").value;
  if (!log.trim()) { $("out").classList.add("hidden"); return; }
  const res = await fetch("/api/analyse", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ log })
  });
  if (!res.ok) { $("sub").textContent = "Analysis failed: " + res.status; return; }
  render(await res.json());
}

$("run").onclick = analyse;
</script>
</body>
</html>
"""
