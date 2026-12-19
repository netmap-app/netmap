/* NetMap front end - reports.js: the Reports view, the daily reports another
   program uploads (POST /api/reports with the API token).
   One of the plain scripts index.html loads in order; they share one
   global scope. Code that runs at load may only use what an earlier
   file (or this one) defines - tests/test_frontend.py checks.

   Read-only. A report is someone else's HTML, so it is never put into this
   page: it opens in a sandboxed iframe from its own URL, which the server
   also serves with a sandboxing CSP - no script, no requests. */

let reportDay = null;        // the date shown; null means the newest

const REPORT_DOT = { ok: "up", warn: "warn", crit: "down" };

function reportRow(r) {
  const d = new Date(r.date + "T12:00:00");
  const label = d.toLocaleDateString([], { weekday: "short", day: "numeric", month: "short", year: "numeric" });
  const dot = REPORT_DOT[r.status] || "na";
  return `<button class="reprow ${r.date === reportDay ? "on" : ""}" data-report="${esc(r.date)}"
      aria-current="${r.date === reportDay ? "true" : "false"}">
    <span class="dot ${dot}" aria-hidden="true"></span>
    <span class="repmain"><b>${esc(label)}</b>
      ${r.summary ? `<span class="repsum">${esc(r.summary)}</span>` : ""}</span>
  </button>`;
}

async function renderReports() {
  const box = $("#reports");
  if (!box.firstChild) box.innerHTML = `<div class="empty-hint">Loading…</div>`;
  let data;
  try { data = await api("/api/reports"); }
  catch { box.innerHTML = `<div class="empty-hint">Could not load.</div>`; return; }
  const rows = data.reports || [];
  if (!rows.some(r => r.date === reportDay)) reportDay = rows.length ? rows[0].date : null;
  const cur = rows.find(r => r.date === reportDay);
  const src = cur ? `/api/reports/${encodeURIComponent(cur.date)}/html` : "";
  box.innerHTML = `
    <div class="ovsec">
      <div class="ovhead"><h2>Daily reports</h2>
        <span class="hint">${rows.length} kept · newest ${data.keep_days} days</span></div>
      ${rows.length ? `<div class="repgrid">
        <div class="card2 replist" role="list">${rows.map(reportRow).join("")}</div>
        <div class="card2 repview">
          <div class="repbar"><b id="repTitle">${esc(cur.title || cur.date)}</b>
            <a class="linkbtn" href="${src}" target="_blank" rel="noopener">Open in new tab</a></div>
          <iframe id="repFrame" title="Report for ${esc(cur.date)}" sandbox="" referrerpolicy="no-referrer"
            src="${src}"></iframe>
        </div></div>`
      : `<div class="empty-hint">No reports yet. A script uploads one with
          <code>POST /api/reports</code> and the API token; they appear here by date.</div>`}
    </div>`;
}

$("#reports").addEventListener("click", ev => {
  const b = ev.target.closest("[data-report]"); if (!b) return;
  reportDay = b.dataset.report;
  renderReports().catch(() => {});
});
