"""The Jinja2 source for the HTML report.

Kept as a module-level string (rather than a packaged ``.j2`` file) so the reporter
works identically from a source checkout and an installed wheel, with no package-data
configuration. Rendered with autoescaping enabled.
"""

from __future__ import annotations

HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>reconaut · {{ r.target.host }}</title>
<style>
*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;background:#0f172a;color:#e2e8f0;line-height:1.5}
a{color:#38bdf8;text-decoration:none}a:hover{text-decoration:underline}
code,.mono{font-family:"SFMono-Regular",Consolas,"Liberation Mono",monospace;font-size:.9em}
header{background:linear-gradient(135deg,#0ea5e9 0%,#1e3a8a 100%);padding:28px 32px;color:#fff}
header h1{margin:0 0 6px;font-size:1.6rem;letter-spacing:.5px}
header .meta{opacity:.92;font-size:.9rem}
header .meta span{margin-right:16px;white-space:nowrap}
.badge-mode{display:inline-block;padding:2px 10px;border-radius:999px;background:rgba(255,255,255,.2);font-size:.8rem}
main{max-width:1100px;margin:0 auto;padding:24px 32px}
section{margin:28px 0}
section h2{font-size:1.1rem;border-left:3px solid #38bdf8;padding-left:10px;margin-bottom:14px}
section h3{font-size:.95rem;margin:18px 0 8px}
.stats{display:flex;flex-wrap:wrap;gap:14px}
.stat{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:14px 18px;min-width:120px;flex:1}
.stat .n{font-size:1.8rem;font-weight:700;color:#38bdf8}
.stat .l{font-size:.78rem;text-transform:uppercase;letter-spacing:.5px;opacity:.7}
table{width:100%;border-collapse:collapse;font-size:.9rem;background:#1e293b;border-radius:10px;overflow:hidden;margin-bottom:8px}
th,td{text-align:left;padding:8px 12px;border-bottom:1px solid #334155;vertical-align:top}
th{background:#334155;font-weight:600}
tr:last-child td{border-bottom:none}
.pill{display:inline-block;padding:1px 9px;border-radius:999px;color:#fff;font-size:.74rem;font-weight:700}
.muted{opacity:.62}
ul.cols{columns:3;list-style:none;padding:0;margin:0}
ul.cols li{padding:2px 0;break-inside:avoid}
footer{max-width:1100px;margin:0 auto;padding:18px 32px 40px;font-size:.8rem;opacity:.6;border-top:1px solid #334155}
.empty{opacity:.6;font-style:italic}
@media(max-width:680px){ul.cols{columns:1}}
</style>
</head>
<body>
<header>
  <h1>reconaut · {{ r.target.host }}</h1>
  <div class="meta">
    <span>target <code>{{ r.target.raw }}</code></span>
    <span>profile <b>{{ r.profile }}</b></span>
    <span class="badge-mode">{{ 'active' if r.active else 'passive' }}</span>
    <span>{{ r.started_at.strftime('%Y-%m-%d %H:%M UTC') }}</span>
    {% if r.duration_s %}<span>{{ '%.1f'|format(r.duration_s) }}s</span>{% endif %}
  </div>
</header>
<main>
  <section>
    <div class="stats">
      <div class="stat"><div class="n">{{ r.subdomains|length }}</div><div class="l">Subdomains</div></div>
      <div class="stat"><div class="n">{{ r.hosts|length }}</div><div class="l">Hosts</div></div>
      <div class="stat"><div class="n">{{ total_ports }}</div><div class="l">Open ports</div></div>
      <div class="stat"><div class="n">{{ r.web_assets|length }}</div><div class="l">Web assets</div></div>
      <div class="stat"><div class="n">{{ r.tls|length }}</div><div class="l">TLS endpoints</div></div>
      <div class="stat"><div class="n">{{ urls_total }}</div><div class="l">URLs</div></div>
      <div class="stat"><div class="n">{{ r.findings|length }}</div><div class="l">Findings</div></div>
    </div>
  </section>

  {% if findings %}
  <section>
    <h2>Findings</h2>
    <table>
      <tr><th>Severity</th><th>Title</th><th>Location</th><th>Module</th></tr>
      {% for f in findings %}
      <tr>
        <td><span class="pill" style="background:{{ sev_colors.get(f.severity.value, '#475569') }}">{{ f.severity.value|upper }}</span></td>
        <td>{{ f.title }}{% if f.description %}<div class="muted">{{ f.description }}</div>{% endif %}</td>
        <td class="mono">{{ f.location or '' }}</td>
        <td class="muted">{{ f.module or '' }}</td>
      </tr>
      {% endfor %}
    </table>
  </section>
  {% endif %}

  {% if r.registration %}
  <section>
    <h2>Registration (WHOIS / RDAP)</h2>
    <table>
      {% for k, v in r.registration.items() %}
      <tr><th style="width:240px">{{ k }}</th><td>{{ v }}</td></tr>
      {% endfor %}
    </table>
  </section>
  {% endif %}

  {% if r.subdomains %}
  <section>
    <h2>Subdomains <span class="muted">({{ r.subdomains|length }})</span></h2>
    <ul class="cols">
      {% for name, sub in r.subdomains|dictsort %}
      <li class="mono">{{ name }}{% if sub.addresses %} <span class="muted">&rarr; {{ sub.addresses|sort|join(', ') }}</span>{% endif %}</li>
      {% endfor %}
    </ul>
  </section>
  {% endif %}

  {% if r.hosts %}
  <section>
    <h2>Hosts &amp; open ports</h2>
    {% for ip, host in r.hosts|dictsort %}
      <h3 class="mono">{{ ip }}{% if host.hostnames %} <span class="muted">{{ host.hostnames|sort|join(', ') }}</span>{% endif %}</h3>
      {% if host.ports %}
      <table>
        <tr><th>Port</th><th>Proto</th><th>Service</th><th>Product</th><th>Version</th></tr>
        {% for p in host.ports|sort(attribute='number') %}
        <tr><td>{{ p.number }}</td><td>{{ p.protocol }}</td><td>{{ p.service or '' }}</td><td>{{ p.product or '' }}</td><td>{{ p.version or '' }}</td></tr>
        {% endfor %}
      </table>
      {% else %}<p class="empty">no open ports found</p>{% endif %}
    {% endfor %}
  </section>
  {% endif %}

  {% if r.web_assets %}
  <section>
    <h2>Web assets</h2>
    <table>
      <tr><th>URL</th><th>Status</th><th>Title</th><th>Server</th><th>Tech</th></tr>
      {% for url, a in r.web_assets|dictsort %}
      <tr>
        <td><a href="{{ url }}" rel="noreferrer">{{ url }}</a></td>
        <td>{{ a.status_code or '' }}</td>
        <td>{{ a.title or '' }}</td>
        <td>{{ a.server or '' }}</td>
        <td class="muted">{{ a.technologies|map(attribute='name')|join(', ') }}</td>
      </tr>
      {% endfor %}
    </table>
  </section>
  {% endif %}

  {% if tls_view %}
  <section>
    <h2>TLS / SSL</h2>
    {% for tv in tls_view %}
      <h3 class="mono">{{ tv.info.host }}:{{ tv.info.port }}</h3>
      <table>
        {% if tv.info.certificate %}
        <tr><th style="width:160px">Subject</th><td class="mono">{{ tv.info.certificate.subject or '' }}</td></tr>
        <tr><th>Issuer</th><td class="mono">{{ tv.info.certificate.issuer or '' }}</td></tr>
        {% if tv.info.certificate.not_after %}<tr><th>Valid until</th><td>{{ tv.info.certificate.not_after.strftime('%Y-%m-%d') }}</td></tr>{% endif %}
        {% if tv.info.certificate.key_type %}<tr><th>Key</th><td>{{ tv.info.certificate.key_type }} {{ tv.info.certificate.key_bits or '' }}</td></tr>{% endif %}
        {% endif %}
        {% if tv.enabled %}<tr><th>Protocols</th><td>{{ tv.enabled|join(', ') }}</td></tr>{% endif %}
        {% if tv.info.weaknesses %}<tr><th>Weaknesses</th><td style="color:#f87171">{{ tv.info.weaknesses|join(', ') }}</td></tr>{% endif %}
      </table>
    {% endfor %}
  </section>
  {% endif %}

  {% if r.dns_records %}
  <section>
    <h2>DNS records</h2>
    <table>
      <tr><th style="width:100px">Type</th><th>Value</th></tr>
      {% for rec in r.dns_records %}
      <tr><td>{{ rec.record_type }}</td><td class="mono">{{ rec.value }}</td></tr>
      {% endfor %}
    </table>
  </section>
  {% endif %}

  {% if url_list %}
  <section>
    <h2>URLs <span class="muted">(showing {{ url_list|length }} of {{ urls_total }})</span></h2>
    <ul class="cols">
      {% for u in url_list %}<li class="mono"><a href="{{ u.url }}" rel="noreferrer">{{ u.url }}</a></li>{% endfor %}
    </ul>
  </section>
  {% endif %}

  <section>
    <h2>Modules executed</h2>
    <table>
      <tr><th>Module</th><th>Phase</th><th>Status</th><th>Items</th><th>Duration</th></tr>
      {% for m in r.module_runs %}
      <tr><td>{{ m.module }}</td><td class="muted">{{ m.phase.value }}</td><td>{{ m.status.value }}</td><td>{{ m.items_found }}</td><td>{{ '%.2f'|format(m.duration_s or 0) }}s</td></tr>
      {% endfor %}
    </table>
  </section>
</main>
<footer>
  Generated by <b>reconaut</b> v{{ version }} · {{ generated.strftime('%Y-%m-%d %H:%M UTC') }} ·
  For authorized security testing and educational use only.
</footer>
</body>
</html>
"""
