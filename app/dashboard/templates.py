"""Dashboard page templates.

SECURITY NOTE, same as app/reporting/renderers/html_renderer.py: attack-surface
data (endpoint paths, parameter names, technology names, JS asset URLs) and
finding content all originate from the SCANNED TARGET, not from SENTINEL itself —
a malicious target could shape its responses to inject markup into a page a human
later views in this dashboard. Every template here uses a Jinja2 `Environment`
with `autoescape=True`, so every `{{ variable }}` interpolation is HTML-escaped by
default. Do not add `| safe` to any variable that ultimately traces back to
crawled/scanned content — only SENTINEL's own static strings should ever bypass
escaping, and none currently need to.

UI NOTE (Phase: dashboard usability pass): the home page is deliberately a single
"paste a URL and go" hero — target URL + Scan button front and center, with mode
and the Ollama model override tucked into a collapsed <details> "Advanced
options" block rather than removed, since tests (and real operators who need
them) still expect those fields to exist in the form. The scan overview page
shows a live, auto-polling progress bar for any non-terminal scan (see
app/dashboard/progress_store.py and the GET /scans/{id}/progress route in
app.py) and falls back to the original static counts/links view once the scan
reaches a terminal state — nothing about the underlying data shown there
changed, only when/how it's revealed.
"""

from __future__ import annotations

from jinja2 import Environment
from markupsafe import Markup

_env = Environment(autoescape=True)

_STYLE = """
:root{
  --bg:#0b0e14; --surface:#131824; --surface-2:#1a2132; --border:#232b3d;
  --text:#e6e9f0; --muted:#8b93a7; --accent:#6366f1; --accent-2:#22d3ee;
  --ok:#22c55e; --bad:#ef4444; --warn:#f59e0b;
  --radius:12px;
}
*{box-sizing:border-box;}
body{
  font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Inter,Helvetica,Arial,sans-serif;
  max-width:980px;margin:0 auto;padding:2rem 1.25rem 4rem;color:var(--text);
  background:
    radial-gradient(ellipse 900px 500px at 50% -10%, rgba(99,102,241,.18), transparent),
    var(--bg);
  min-height:100vh;
}
nav{margin-bottom:2rem;display:flex;align-items:center;gap:.5rem;font-size:.9rem;}
nav a{color:var(--muted);text-decoration:none;}
nav a:hover{color:var(--text);}
nav .brand{color:var(--text);font-weight:700;letter-spacing:.02em;margin-right:.75rem;}
nav .sep{color:var(--border);}
h1{font-size:1.3rem;margin:0 0 1rem;font-weight:650;}
h2{font-size:1rem;margin-top:2.25rem;margin-bottom:.75rem;font-weight:650;
  color:var(--text);}
table{border-collapse:collapse;width:100%;margin:.5rem 0;background:var(--surface);
  border:1px solid var(--border);border-radius:var(--radius);overflow:hidden;}
td,th{padding:.6rem .9rem;text-align:left;border-bottom:1px solid var(--border);
  font-size:.88rem;}
th{background:var(--surface-2);color:var(--muted);font-weight:600;
  text-transform:uppercase;font-size:.72rem;letter-spacing:.05em;}
tr:last-child td{border-bottom:none;}
.badge{display:inline-block;padding:.15rem .55rem;border-radius:999px;color:white;
  font-size:.72rem;font-weight:600;letter-spacing:.02em;}
.status-complete{background:rgba(34,197,94,.18);color:#4ade80;border:1px solid rgba(34,197,94,.35);}
.status-stopped{background:rgba(239,68,68,.18);color:#f87171;border:1px solid rgba(239,68,68,.35);}
.status-default{background:rgba(99,102,241,.18);color:#a5b4fc;border:1px solid rgba(99,102,241,.35);}
.cov-ran{background:rgba(34,197,94,.18);color:#4ade80;border:1px solid rgba(34,197,94,.35);}
.cov-errored{background:rgba(239,68,68,.18);color:#f87171;border:1px solid rgba(239,68,68,.35);}
.cov-skipped_mode{background:rgba(245,158,11,.18);color:#fbbf24;border:1px solid rgba(245,158,11,.35);}
.cov-never_attempted{background:var(--surface-2);color:var(--muted);border:1px solid var(--border);}
code{background:var(--surface-2);padding:.15rem .4rem;border-radius:5px;
  font-size:.85rem;color:#c7d2fe;border:1px solid var(--border);}
.muted{color:var(--muted);font-size:.85rem;}
a.link{color:var(--accent-2);text-decoration:none;}
a.link:hover{text-decoration:underline;}

/* ---- Hero / quick-scan card ---- */
.hero{text-align:center;padding:2.5rem 1rem 1rem;}
.hero h1{font-size:2rem;margin-bottom:.4rem;font-weight:750;
  background:linear-gradient(135deg,#fff,#a5b4fc 60%,var(--accent-2));
  -webkit-background-clip:text;background-clip:text;color:transparent;}
.hero p.tagline{color:var(--muted);font-size:1rem;margin:0 0 2rem;}

.quickscan{background:var(--surface);border:1px solid var(--border);
  border-radius:16px;padding:1.75rem;margin-bottom:2rem;
  box-shadow:0 20px 60px -20px rgba(0,0,0,.5);}
.quickscan form{display:flex;flex-direction:column;gap:0;}
.url-row{display:flex;gap:.6rem;}
.url-row input[type=text]{
  flex:1;padding:.9rem 1.1rem;font-size:1.05rem;border-radius:10px;
  border:1.5px solid var(--border);background:var(--surface-2);color:var(--text);
  outline:none;transition:border-color .15s ease, box-shadow .15s ease;
}
.url-row input[type=text]::placeholder{color:#5b6378;}
.url-row input[type=text]:focus{border-color:var(--accent);
  box-shadow:0 0 0 3px rgba(99,102,241,.25);}
.url-row button{
  padding:.9rem 1.6rem;font-size:1rem;font-weight:650;border:none;border-radius:10px;
  background:linear-gradient(135deg,var(--accent),#8183f4);color:white;cursor:pointer;
  transition:transform .1s ease, box-shadow .15s ease;white-space:nowrap;
}
.url-row button:hover{box-shadow:0 8px 24px -8px rgba(99,102,241,.6);
  transform:translateY(-1px);}
.url-row button:active{transform:translateY(0);}
.url-row button:disabled{opacity:.6;cursor:wait;transform:none;}

.auth-row{display:flex;align-items:center;gap:.5rem;margin-top:1rem;
  font-size:.85rem;color:var(--muted);}
.auth-row input{width:auto;accent-color:var(--accent);}
.auth-row label{margin:0;}

details.advanced{margin-top:1rem;}
details.advanced summary{cursor:pointer;color:var(--muted);font-size:.85rem;
  user-select:none;list-style:none;display:inline-flex;align-items:center;gap:.35rem;}
details.advanced summary::-webkit-details-marker{display:none;}
details.advanced summary:before{content:'›';display:inline-block;transition:transform .15s ease;
  font-size:1.1rem;}
details.advanced[open] summary:before{transform:rotate(90deg);}
details.advanced summary:hover{color:var(--text);}
.advanced-body{display:grid;grid-template-columns:1fr 1fr;gap:1rem;margin-top:.85rem;}
.advanced-body .field{display:flex;flex-direction:column;gap:.3rem;}
.advanced-body label{font-size:.78rem;color:var(--muted);font-weight:600;}
.advanced-body select,.advanced-body input[type=text],.advanced-body textarea{
  padding:.55rem .7rem;border-radius:8px;border:1px solid var(--border);
  background:var(--surface-2);color:var(--text);font-size:.88rem;}
.advanced-body textarea{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  font-size:.8rem;resize:vertical;line-height:1.4;}
.advanced-body .mode-hint{grid-column:1/-1;font-size:.76rem;color:var(--muted);margin:0;}
.advanced-body .field.full-width,.advanced-body .field.ai-toggle{grid-column:1/-1;}
.advanced-body .ai-toggle label{display:flex;align-items:center;gap:.5rem;
  font-size:.82rem;color:var(--text);font-weight:400;cursor:pointer;}
.advanced-body .ai-toggle input[type=checkbox]{width:auto;accent-color:var(--accent);
  flex-shrink:0;}

.error-banner{background:rgba(239,68,68,.12);border:1px solid rgba(239,68,68,.35);
  color:#fca5a5;padding:.8rem 1rem;border-radius:10px;margin-bottom:1.5rem;font-size:.88rem;}

/* ---- Progress bar ---- */
.progress-card{background:var(--surface);border:1px solid var(--border);
  border-radius:16px;padding:1.75rem;margin-bottom:2rem;
  box-shadow:0 20px 60px -20px rgba(0,0,0,.5);}
.progress-card .stage-label{display:flex;align-items:center;gap:.6rem;
  font-size:1.05rem;font-weight:600;margin-bottom:1rem;}
.spinner{width:18px;height:18px;border-radius:50%;
  border:2.5px solid rgba(99,102,241,.25);border-top-color:var(--accent);
  animation:spin .7s linear infinite;flex-shrink:0;}
@keyframes spin{to{transform:rotate(360deg);}}
.progress-track{width:100%;height:10px;border-radius:999px;background:var(--surface-2);
  overflow:hidden;position:relative;border:1px solid var(--border);}
.progress-fill{height:100%;border-radius:999px;
  background:linear-gradient(90deg,var(--accent),var(--accent-2));
  width:2%;transition:width .5s cubic-bezier(.4,0,.2,1);position:relative;overflow:hidden;}
.progress-fill::after{content:'';position:absolute;inset:0;
  background:linear-gradient(90deg,transparent,rgba(255,255,255,.35),transparent);
  width:40%;animation:shimmer 1.4s ease-in-out infinite;}
@keyframes shimmer{0%{transform:translateX(-120%);}100%{transform:translateX(350%);}}
.stage-list{display:flex;flex-wrap:wrap;gap:.5rem;margin-top:1.1rem;}
.stage-chip{font-size:.72rem;padding:.25rem .6rem;border-radius:999px;
  border:1px solid var(--border);color:var(--muted);background:var(--surface-2);
  display:inline-flex;align-items:center;gap:.3rem;}
.stage-chip.done{color:#4ade80;border-color:rgba(34,197,94,.35);
  background:rgba(34,197,94,.1);}
.stage-chip.active{color:#a5b4fc;border-color:rgba(99,102,241,.4);
  background:rgba(99,102,241,.14);}
.stage-chip.failed{color:#f87171;border-color:rgba(239,68,68,.35);
  background:rgba(239,68,68,.1);}
"""

_LAYOUT = _env.from_string(
    """<!DOCTYPE html><html><head><meta charset='utf-8'>
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }} - SENTINEL Dashboard</title>
<style>{{ style }}</style></head><body>
<nav><span class="brand">SENTINEL</span><span class="sep">/</span><a href="/">Scans</a>{% if scan_id %}
<span class="sep">/</span><a href="/scans/{{ scan_id }}">{{ scan_id[:8] }}</a>{% endif %}</nav>
{{ body }}
</body></html>"""
)


def render_page(title: str, body: str, scan_id: str | None = None) -> str:
    """`body` is always the output of one of this module's own `_env.from_string(...)`
    sub-templates, each of which already auto-escapes every variable it
    interpolates. Wrapping it in `Markup()` here tells the outer layout template
    not to re-escape it — without this, entities like `&lt;` produced by the inner
    template's escaping would themselves get escaped again into `&amp;lt;`,
    corrupting (not un-escaping) the output. Safe specifically because every
    caller of `render_page()` in this module passes only its own
    already-autoescaped template output, never raw target-controlled data."""
    return _LAYOUT.render(title=title, style=_STYLE, body=Markup(body), scan_id=scan_id)


_QUICKSCAN_FORM = _env.from_string(
    """
<div class="hero">
<h1>Scan anything. Just paste a URL.</h1>
<p class="tagline">AI-assisted, context-aware web application security testing.</p>
</div>
<div class="quickscan">
<form method="post" action="/scans/quick-start" id="quickscan-form">
<div class="url-row">
<input type="text" id="target_input" name="target_input"
placeholder="https://example.com, example.com, or 10.0.0.5" required autofocus>
<button type="submit" id="quickscan-submit">Scan</button>
</div>

<div class="auth-row">
<input type="checkbox" id="authorized" name="authorized" value="yes" required>
<label for="authorized">I confirm I am authorized to test this target.</label>
</div>

<details class="advanced">
<summary>Advanced options</summary>
<div class="advanced-body">
<div class="field">
<label for="mode">Mode</label>
<select id="mode" name="mode">
<option value="passive" selected>passive — headers only, zero intrusive requests</option>
<option value="safe">safe — recommended default</option>
<option value="active">active — intrusive, only for targets you can actively test</option>
</select>
</div>
<div class="field">
<label for="ollama_model">Ollama model (optional)</label>
<input type="text" id="ollama_model" name="ollama_model"
placeholder="auto-detected if left blank">
</div>
<p class="mode-hint">Start with passive/safe. Only use active mode against targets
you're explicitly authorized to actively test.</p>

<div class="field ai-toggle">
<label><input type="checkbox" id="ai_classify" name="ai_classify" value="yes">
Enable AI classification (per-endpoint, off by default — slow, and its
output isn't used to change what's tested)</label>
</div>
<div class="field ai-toggle">
<label><input type="checkbox" id="ai_analysis" name="ai_analysis" value="yes">
Enable AI analysis verdict (one call summarizing final findings, off by
default for quick-scan)</label>
</div>

<div class="field full-width">
<label for="advanced_config">Advanced target config (YAML, optional)</label>
<textarea id="advanced_config" name="advanced_config" rows="6"
placeholder="auth_contexts:
  - label: user_a
    kind: header
    name: Authorization
    env_var: SENTINEL_AUTH_USER_A
    owned_id: &quot;123&quot;
race_condition_endpoints:
  - path: /api/redeem
    method: POST"></textarea>
<p class="mode-hint">Merged into the generated config's target section —
this is how to enable role_swap_authorization (needs 2+ auth_contexts, each
with a distinct owned_id) or race_condition (needs an explicit
race_condition_endpoints entry) from here instead of the CLI. Neither
scanner can be meaningfully auto-configured from a URL alone — see
docs/scanners.md. Leave blank to skip both; name/scope/seed_urls here are
ignored, so this can't widen scope beyond the URL above.</p>
</div>
</div>
</details>

</form>
</div>
<script>
document.getElementById('quickscan-form').addEventListener('submit', function () {
  var btn = document.getElementById('quickscan-submit');
  btn.disabled = true;
  btn.textContent = 'Starting...';
});
</script>
"""
)

_HOME_BODY = _env.from_string(
    """
{{ quickscan_form }}
{% if scans %}
<h2>Recent scans</h2>
<table>
<tr><th>Target</th><th>Mode</th><th>Status</th><th>Started</th><th></th></tr>
{% for row in scans %}
<tr>
<td>{{ row.target_name }}</td>
<td>{{ row.mode }}</td>
<td><span class="badge status-{{ row.status_class }}">{{ row.status }}</span></td>
<td class="muted">{{ row.started_at }}</td>
<td><a class="link" href="/scans/{{ row.id }}">view</a></td>
</tr>
{% endfor %}
</table>
{% else %}
<p class="muted">No scans yet — paste a URL above, or run
<code>sentinel scan create</code> from the CLI.</p>
{% endif %}
"""
)


def render_home(scans: list[dict]) -> str:
    quickscan_form = _QUICKSCAN_FORM.render()
    body = _HOME_BODY.render(scans=scans, quickscan_form=Markup(quickscan_form))
    return render_page("Scans", body)


_ERROR_BODY = _env.from_string(
    """<div class="error-banner"><strong>{{ title }}</strong><br>{{ message }}</div>
<p><a class="link" href="/">&laquo; Back to scans</a></p>"""
)


def render_error(title: str, message: str) -> str:
    body = _ERROR_BODY.render(title=title, message=message)
    return render_page(title, body)


_PROGRESS_BLOCK = _env.from_string(
    """
<div class="progress-card" id="progress-card">
<div class="stage-label"><span class="spinner" id="progress-spinner"></span>
<span id="progress-stage-text">Starting scan&hellip;</span></div>
<div class="progress-track"><div class="progress-fill" id="progress-fill"></div></div>
<div class="stage-list" id="stage-chips">
<span class="stage-chip" data-stage="create">Validate scope</span>
<span class="stage-chip" data-stage="crawl">Crawl</span>
<span class="stage-chip" data-stage="discover-js">Discover JS</span>
<span class="stage-chip" data-stage="classify">AI analysis</span>
<span class="stage-chip" data-stage="test">Scan</span>
<span class="stage-chip" data-stage="verify">Verify</span>
<span class="stage-chip" data-stage="report">Report</span>
</div>
</div>
<script>
(function () {
  var scanId = {{ scan_id_json }};
  var fill = document.getElementById('progress-fill');
  var stageText = document.getElementById('progress-stage-text');
  var spinner = document.getElementById('progress-spinner');
  var chips = document.querySelectorAll('.stage-chip');
  var order = ['create','crawl','discover-js','classify','test','verify','report'];

  function paintChips(currentStage, currentStatus) {
    var currentIdx = order.indexOf(currentStage);
    chips.forEach(function (chip) {
      var s = chip.getAttribute('data-stage');
      var idx = order.indexOf(s);
      chip.classList.remove('done', 'active', 'failed');
      if (idx < currentIdx || (idx === currentIdx && currentStatus === 'done')) {
        chip.classList.add('done');
      } else if (idx === currentIdx && currentStatus === 'failed') {
        chip.classList.add('failed');
      } else if (idx === currentIdx) {
        chip.classList.add('active');
      }
    });
  }

  function poll() {
    fetch('/scans/' + scanId + '/progress')
      .then(function (r) { return r.json(); })
      .then(function (data) {
        fill.style.width = data.percent + '%';
        stageText.textContent = data.label +
          (data.stage_status === 'failed' ? ' — failed, see logs' : '\u2026');
        paintChips(data.stage, data.stage_status);
        if (data.stage_status === 'failed') {
          spinner.style.display = 'none';
        }
        if (data.is_terminal) {
          stageText.textContent = 'Done — loading results\u2026';
          setTimeout(function () { window.location.reload(); }, 600);
          return;
        }
        setTimeout(poll, 1200);
      })
      .catch(function () { setTimeout(poll, 2000); });
  }

  poll();
})();
</script>
"""
)

_SCAN_OVERVIEW_BODY = _env.from_string(
    """
{% if not is_terminal %}
{{ progress_block }}
{% endif %}

<p><strong>Target:</strong> {{ target_name }}<br>
<strong>Mode:</strong> {{ mode }}<br>
<strong>Status:</strong> <span class="badge status-{{ status_class }}">{{ status }}</span><br>
{% if stopped_reason %}<strong>Stopped reason:</strong> {{ stopped_reason }}<br>{% endif %}
<strong>Started:</strong> {{ started_at }}</p>

<h2>Attack Surface</h2>
<table>
<tr><th>Hosts</th><th>Endpoints</th><th>Parameters</th><th>Technologies</th><th>JS assets</th></tr>
<tr>
<td>{{ counts.hosts }}</td><td>{{ counts.endpoints }}</td><td>{{ counts.parameters }}</td>
<td>{{ counts.technologies }}</td><td>{{ counts.js_assets }}</td>
</tr>
</table>
<p><a class="link" href="/scans/{{ scan_id }}/attack-surface">View attack surface &raquo;</a></p>

<h2>Findings</h2>
<table>
<tr><th>Disposition</th><th>Count</th></tr>
{% for label, count in disposition_counts.items() %}
<tr><td>{{ label }}</td><td>{{ count }}</td></tr>
{% endfor %}
</table>
{% if not disposition_counts %}<p class="muted">No findings yet.</p>{% endif %}
<p><a class="link" href="/scans/{{ scan_id }}/findings">View full findings report &raquo;</a></p>

<h2>AI Reasoning</h2>
<p class="muted">{{ classification_count }} classification(s) recorded
({{ ai_count }} via AI, {{ fallback_count }} fallback).</p>
<p><a class="link" href="/scans/{{ scan_id }}/classifications">View AI reasoning &raquo;</a></p>

{% if scanner_coverage %}
<h2>Scanner Coverage</h2>
<p class="muted">Which of the registered scanners actually ran against this
scan — a scanner that ran and found nothing looks identical to one that
never ran at all if you only look at the findings list, so this answers
that directly. See docs/scanners.md for what each status means and which
scanners need extra config (<code>role_swap_authorization</code>,
<code>race_condition</code>) to ever produce findings even when they ran.</p>
<table>
<tr><th>Scanner</th><th>Status</th></tr>
{% for row in scanner_coverage %}
<tr>
<td><code>{{ row.name }}</code></td>
<td><span class="badge cov-{{ row.status }}">{{ row.status.replace('_', ' ') }}</span></td>
</tr>
{% endfor %}
</table>
{% endif %}
"""
)


def render_scan_overview(
    scan_id: str, target_name: str, mode: str, status: str, status_class: str,
    stopped_reason: str | None, started_at: str, counts: dict, disposition_counts: dict,
    classification_count: int, ai_count: int, fallback_count: int,
    scanner_coverage: list[dict] | None = None,
    is_terminal: bool = True,
) -> str:
    import json

    progress_block = ""
    if not is_terminal:
        # scan_id is SENTINEL's own generated UUID (app/storage/models.py's
        # _uuid default), never target-controlled — safe to mark as Markup so
        # Jinja2's autoescape doesn't HTML-entity-escape the quotes this JSON
        # literal needs inside the <script> block below (escaping them would
        # produce invalid, broken JavaScript, not merely cosmetically wrong
        # output). Every OTHER interpolation in this module stays unescaped
        # from target-controlled data, per this file's module docstring.
        progress_block = _PROGRESS_BLOCK.render(scan_id_json=Markup(json.dumps(scan_id)))
    body = _SCAN_OVERVIEW_BODY.render(
        scan_id=scan_id, target_name=target_name, mode=mode, status=status,
        status_class=status_class, stopped_reason=stopped_reason, started_at=started_at,
        counts=counts, disposition_counts=disposition_counts,
        classification_count=classification_count, ai_count=ai_count, fallback_count=fallback_count,
        scanner_coverage=scanner_coverage or [],
        is_terminal=is_terminal, progress_block=Markup(progress_block),
    )
    return render_page(f"Scan {scan_id[:8]}", body, scan_id=scan_id)


_ATTACK_SURFACE_BODY = _env.from_string(
    """
{% for host in hosts %}
<h2>{{ host.hostname }}</h2>
{% if host.technologies %}
<p><strong>Technologies:</strong>
{% for t in host.technologies %}<span class="badge status-default">{{ t.name }}
{% if t.version %}{{ t.version }}{% endif %}</span> {% endfor %}</p>
{% endif %}
<table>
<tr><th>Method</th><th>Path</th><th>Source</th><th>Parameters</th></tr>
{% for e in host.endpoints %}
<tr>
<td>{{ e.method }}</td>
<td><code>{{ e.path }}</code></td>
<td class="muted">{{ e.source }}</td>
<td>{% for p in e.parameters %}<code>{{ p }}</code> {% endfor %}</td>
</tr>
{% endfor %}
</table>
{% endfor %}
{% if not hosts %}<p class="muted">No attack surface discovered yet.</p>{% endif %}
"""
)


def render_attack_surface(scan_id: str, hosts: list[dict]) -> str:
    body = _ATTACK_SURFACE_BODY.render(hosts=hosts)
    return render_page("Attack Surface", body, scan_id=scan_id)


_CLASSIFICATIONS_BODY = _env.from_string(
    """
<table>
<tr><th>Endpoint</th><th>Parameter</th><th>Classification</th><th>Risk</th>
<th>Recommended tests</th><th>Source</th><th>Reason</th></tr>
{% for c in classifications %}
<tr>
<td>{{ c.endpoint_method }} <code>{{ c.endpoint_path }}</code></td>
<td>{% if c.parameter_name %}<code>{{ c.parameter_name }}</code>{% else %}
<span class="muted">-</span>{% endif %}</td>
<td>{{ c.classification }}</td>
<td>{{ c.risk_score }}</td>
<td>{{ c.recommended_tests | join(', ') }}</td>
<td>{{ c.source }}</td>
<td class="muted">{{ c.reason }}</td>
</tr>
{% endfor %}
</table>
{% if not classifications %}<p class="muted">No AI classifications recorded yet.</p>{% endif %}
"""
)


def render_classifications(scan_id: str, classifications: list[dict]) -> str:
    body = _CLASSIFICATIONS_BODY.render(classifications=classifications)
    return render_page("AI Reasoning", body, scan_id=scan_id)
