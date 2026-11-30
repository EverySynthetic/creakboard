"""Creakboard UI: the one HTML document (inline CSS and JS, nothing loaded from anywhere else).

The page contains no URL at all. All text from the machine reaches the DOM through textContent, never innerHTML. The server
sends a Content-Security-Policy that allows exactly this stylesheet and this script by hash (see page_csp).
"""
from __future__ import annotations

import base64
import hashlib

STYLE = """
:root{color-scheme:light dark;--bg:#f5f4ef;--fg:#1c2226;--muted:#56616a;--card:#ffffff;--line:#d6d3ca;--accent:#1b5c8c;--accent-fg:#ffffff;
--high:#9b1c22;--high-bg:#fbe8e9;--med:#8a4a00;--med-bg:#fdefd9;--low:#5c5200;--low-bg:#f7f2d4;--info:#3d4a55;--info-bg:#e8edf1;
--ok:#1d5c3a;--ok-bg:#e3f2e9;--focus:#0b5cff}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#14181b;--fg:#e6e9eb;--muted:#a0abb3;--card:#1d2327;--line:#38424a;--accent:#7bb6e6;--accent-fg:#0d1418;
--high:#ff9aa0;--high-bg:#3a1f22;--med:#f2b866;--med-bg:#3a2c16;--low:#e0d27a;--low-bg:#34310f;--info:#b7c4cf;--info-bg:#252d33;--ok:#8fd4a9;--ok-bg:#16301f;--focus:#8fb8ff}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:46rem;margin:0 auto;padding:16px 16px 48px}
h1{font-size:1.6rem;margin:8px 0 0;letter-spacing:.01em}
h2{font-size:1.2rem;margin:32px 0 8px}
h3{font-size:1rem;margin:4px 0 6px;overflow-wrap:anywhere}
p{margin:6px 0}
.tag{color:var(--muted);margin:0 0 16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:10px 0}
.status{border-left-width:8px}
.status h2{margin:0 0 4px;font-size:1.3rem}
.st-none{border-left-color:var(--accent)}
.st-ok{border-left-color:var(--ok)}
.st-high{border-left-color:var(--high)}
.st-medium{border-left-color:var(--med)}
.st-low{border-left-color:var(--low)}
.st-info{border-left-color:var(--info)}
.meta{color:var(--muted);font-size:.9rem;margin:2px 0}
.actions{display:flex;flex-wrap:wrap;gap:10px;margin:14px 0 4px}
button{font:inherit;min-height:44px;padding:8px 16px;border-radius:8px;border:2px solid var(--accent);background:var(--card);color:var(--fg);cursor:pointer}
button.primary{background:var(--accent);color:var(--accent-fg)}
button:disabled{opacity:.55;cursor:not-allowed}
button:focus-visible,summary:focus-visible{outline:3px solid var(--focus);outline-offset:2px}
.badge{display:inline-block;font-size:.8rem;font-weight:700;letter-spacing:.04em;text-transform:uppercase;padding:2px 8px;border-radius:999px;border:1px solid currentColor}
.sev-high{border-left:6px solid var(--high)}.sev-high .badge{color:var(--high);background:var(--high-bg)}
.sev-medium{border-left:6px solid var(--med)}.sev-medium .badge{color:var(--med);background:var(--med-bg)}
.sev-low{border-left:6px solid var(--low)}.sev-low .badge{color:var(--low);background:var(--low-bg)}
.sev-info{border-left:6px solid var(--info)}.sev-info .badge{color:var(--info);background:var(--info-bg)}
.ftop{display:flex;flex-wrap:wrap;gap:8px;align-items:center;color:var(--muted);font-size:.9rem}
.mean b,.todo b{display:block;font-size:.85rem;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
ul.lines{margin:6px 0;padding-left:1.2rem}
ul.lines li{overflow-wrap:anywhere}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.9em;overflow-wrap:anywhere}
details{margin:6px 0}
summary{cursor:pointer;color:var(--accent);min-height:24px}
.part{border-top:1px solid var(--line);padding:10px 0}
.part:first-child{border-top:0}
.verdict{font-weight:700}
.v-changed{color:var(--med)}.v-not_visible{color:var(--info)}.v-unchanged{color:var(--ok)}
.empty{color:var(--muted)}
.note{color:var(--muted);font-size:.9rem;margin-top:28px}
.banner{border:1px solid var(--line);background:var(--info-bg);border-radius:8px;padding:8px 12px;margin:10px 0}
.banner.err{background:var(--high-bg);color:var(--high);border-color:var(--high)}
dialog{max-width:30rem;width:calc(100% - 32px);border:2px solid var(--accent);border-radius:12px;background:var(--card);color:var(--fg);padding:18px}
dialog::backdrop{background:rgba(0,0,0,.55)}
dialog .actions{justify-content:flex-end}
[hidden]{display:none!important}
.plan h2{margin-top:0}
.plan .caps{font-weight:800;text-transform:uppercase;letter-spacing:.02em;margin:4px 0}
.agent-card{border-left:6px solid var(--accent)}
.agent-card.full-trust{border-left-color:var(--med)}
.loud{font-weight:800;letter-spacing:.04em;text-transform:uppercase;color:var(--med);margin:6px 0}
.plan input{font:inherit;min-height:44px;width:100%;padding:8px 10px;border:2px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg)}
.plan label{display:block;font-weight:700;margin:12px 0 4px}
@media (max-width:420px){button{width:100%}.actions{flex-direction:column}}
"""

SCRIPT = r"""
(function () {
  'use strict';
  var TOKEN = document.querySelector('meta[name="creakboard-token"]').getAttribute('content');
  var ST = null, timer = null, autoTried = false;
  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function when(sec) {
    if (!sec) return '';
    try { return new Date(sec * 1000).toLocaleString(); } catch (e) { return String(sec); }
  }
  function api(method, path, body) {
    var opts = { method: method, credentials: 'same-origin', cache: 'no-store', headers: { 'X-Creakboard-Token': TOKEN } };
    if (method === 'POST') { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body || {}); }
    // A request that never answers must not freeze the page (0.6.4 VM: stuck on "Taking a new baseline" for 6 min).
    var ctl = (typeof AbortController === 'function') ? new AbortController() : null, tid = null;
    if (ctl) { opts.signal = ctl.signal; tid = setTimeout(function () { ctl.abort(); }, 60000); }
    return fetch(path, opts).then(function (r) {
      if (tid) clearTimeout(tid);
      return r.json().then(function (d) { return { status: r.status, data: d }; }, function () { return { status: r.status, data: {} }; });
    }, function (e) {
      if (tid) clearTimeout(tid);
      return { status: (e && e.name === 'AbortError') ? -1 : 0, data: {} };   // -1 = slow answer, try again; 0 = Creakboard is not running any more
    });
  }
  function banner(text, isError) {
    var b = $('banner');
    clear(b);
    if (!text) { b.hidden = true; return; }
    b.hidden = false;
    b.className = 'banner' + (isError ? ' err' : '');
    b.textContent = text;
  }

  function renderStatus(st) {
    var card = $('status'), rep = st.report;
    clear(card);
    var cls = 'st-none', head, sub = [];
    if (st.running) {
      head = st.job === 'baseline' ? 'Taking a new baseline, then checking...' : 'Checking this computer...';
    } else if (!rep) {
      head = st.error ? 'The last check did not finish' : 'No check has run yet';
    } else if (rep.status === 'no_baseline') {
      head = 'No baseline yet';
      sub.push('Creakboard has nothing to compare this computer with. A baseline records how things are now, so later checks can show what changed.');
    } else if (rep.status === 'no_changes_observed') {
      head = 'No changes since your baseline';
      cls = 'st-ok';
      sub.push('This means only that nothing Creakboard can see differs from your baseline. If something was already wrong when the baseline was taken, the baseline contains it.');
    } else {
      head = rep.summary.headline;
      cls = rep.summary.alerts > 0 ? 'st-high' : (rep.summary.worst ? 'st-' + rep.summary.worst : 'st-info');
    }
    var tw = rep && rep.tripwires;
    if (tw && tw.alarm) cls = 'st-high';
    card.className = 'card status ' + cls;
    if (tw && tw.show && tw.alarm) {
      for (var t = 0; t < tw.lines.length; t++) card.appendChild(el(t === 0 ? 'h2' : 'p', null, tw.lines[t]));
    }
    card.appendChild(el('h2', null, head));
    for (var i = 0; i < sub.length; i++) card.appendChild(el('p', null, sub[i]));
    if (st.error) card.appendChild(el('p', null, st.error));
    if (rep) {
      card.appendChild(el('p', 'meta', 'Last check: ' + when(rep.generated)));
      if (rep.summary.not_baselined) card.appendChild(el('p', 'meta', rep.summary.not_baselined));
      if (rep.summary.newly_visible) card.appendChild(el('p', 'meta', rep.summary.newly_visible));
      card.appendChild(el('p', 'meta', 'Places Creakboard could not look: ' + rep.counts.not_visible));
      if (rep.updates && rep.updates.text) card.appendChild(el('p', 'meta', rep.updates.text));
      if (tw && tw.show && !tw.alarm) {
        for (var u = 0; u < tw.lines.length; u++) card.appendChild(el('p', 'meta', tw.lines[u]));
      }
      if (rep.omitted) card.appendChild(el('p', 'meta', rep.omitted + ' more change(s) are not listed here.'));
    } else if (!st.running && !st.error) {
      card.appendChild(el('p', 'meta', 'Press "Check now" to compare this computer with your baseline.'));
    }
    card.appendChild(el('p', 'meta', st.baseline.exists ? 'Baseline taken: ' + when(st.baseline.time) : 'Baseline: none yet'));
  }

  function renderButtons(st) {
    var bl = $('btn-baseline');
    bl.textContent = st.baseline.exists ? 'Accept the current state as the new baseline' : 'Take a baseline now';
    $('btn-check').disabled = !!st.running;
    bl.disabled = !!st.running;
  }

  function finding(f) {
    var a = el('article', 'card sev-' + f.group);
    var top = el('div', 'ftop');
    top.appendChild(el('span', 'badge', f.group_label + ' ' + f.severity));
    top.appendChild(el('span', null, f.status_label + ' - ' + f.kind_label));
    a.appendChild(top);
    a.appendChild(el('h3', null, f.title));
    if (f.files.length) {
      var ul = el('ul', 'lines');
      for (var i = 0; i < f.files.length; i++) {
        var li = el('li', null, 'File: ');
        li.appendChild(el('code', null, f.files[i]));
        ul.appendChild(li);
      }
      a.appendChild(ul);
    }
    var m = el('p', 'mean'); m.appendChild(el('b', null, 'What this means')); m.appendChild(document.createTextNode(f.meaning)); a.appendChild(m);
    if (f.origin_text) { var o = el('p', 'origin'); o.appendChild(document.createTextNode(f.origin_text)); a.appendChild(o); }
    if (f.options_text) { var op = el('p', 'origin'); op.appendChild(document.createTextNode(f.options_text)); a.appendChild(op); }
    var t = el('p', 'todo'); t.appendChild(el('b', null, 'What to do')); t.appendChild(document.createTextNode(f.advice)); a.appendChild(t);
    if (f.reasons.length) {
      var d = el('details'); d.appendChild(el('summary', null, 'Why it scored ' + f.severity + ' out of 100'));
      var rl = el('ul', 'lines');
      for (var j = 0; j < f.reasons.length; j++) {
        rl.appendChild(el('li', null, f.reasons[j].text + ' (' + (f.reasons[j].points > 0 ? '+' : '') + f.reasons[j].points + ')'));
      }
      d.appendChild(rl);
      d.appendChild(el('p', 'meta', 'Item id: ' + f.id));
      a.appendChild(d);
    }
    return a;
  }

  function renderFindings(st) {
    var box = $('findings'); clear(box);
    var rep = st.report;
    if (!rep || rep.status === 'no_baseline') return;
    var any = false;
    for (var g = 0; g < rep.groups.length; g++) {
      var grp = rep.groups[g];
      if (!grp.findings.length) continue;
      any = true;
      box.appendChild(el('h2', null, grp.label + ' (' + grp.findings.length + ')'));
      for (var i = 0; i < grp.findings.length; i++) box.appendChild(finding(grp.findings[i]));
    }
    if (!any) {
      box.appendChild(el('h2', null, 'Changes'));
      box.appendChild(el('p', 'empty', 'Nothing differs from your baseline in the places Creakboard looks.'));
    }
  }

  function renderPosture(st) {
    var box = $('posture'); clear(box);
    var rep = st.report;
    box.appendChild(el('h2', null, 'Network and radios'));
    if (!rep) { box.appendChild(el('p', 'empty', 'Nothing to show until a check has run.')); return; }
    var p = rep.posture, c = el('div', 'card');
    if (p.status_text) c.appendChild(el('p', null, p.status_text));
    for (var i = 0; i < p.parts.length; i++) {
      var part = p.parts[i], d = el('div', 'part');
      var h = el('p'); h.appendChild(el('strong', null, part.label + ': '));
      h.appendChild(el('span', 'verdict v-' + part.verdict, part.verdict_label));
      d.appendChild(h);
      for (var j = 0; j < part.checks.length; j++) {
        var ck = part.checks[j];
        if (ck.verdict === 'not_visible') d.appendChild(el('p', 'meta', ck.label + ': not visible (' + ck.reason + ')'));
        for (var k = 0; k < ck.changes.length; k++) {
          d.appendChild(el('p', 'meta', ck.label + ': ' + ck.changes[k].what + (ck.changes[k].accepted ? ' (on your known-good list)' : '')));
        }
      }
      c.appendChild(d);
    }
    if (p.note) c.appendChild(el('p', 'meta', p.note));
    box.appendChild(c);
  }

  function renderAdvisories(st) {
    var box = $('advisories'); clear(box);
    var rep = st.report;
    box.appendChild(el('h2', null, 'Advisories'));
    if (!rep) { box.appendChild(el('p', 'empty', 'Nothing to show until a check has run.')); return; }
    var a = rep.advisories, c = el('div', 'card');
    c.appendChild(el('p', 'meta', 'PHP, Ollama and Node.js versions, and the LiteLLM releases and proxy range named in GHSA-92x9-889m-jgmw and GHSA-7hp6-4w63-5g45, compared with published problems from October 2026.'));
    for (var i = 0; i < a.products.length; i++) {
      var pr = a.products[i], d = el('div', 'part');
      var h = el('p'); h.appendChild(el('strong', null, pr.label + (pr.version ? ' ' + pr.version : '') + ': '));
      h.appendChild(document.createTextNode(pr.text));
      d.appendChild(h);
      if (pr.exposure_text) d.appendChild(el('p', 'meta', pr.exposure_text));
      if (pr.cves.length) d.appendChild(el('p', 'meta', 'Reference: ' + pr.cves.join(', ')));
      c.appendChild(d);
    }
    c.appendChild(el('p', 'meta', a.footprints_text));
    c.appendChild(el('p', 'meta', a.mitigation_text));
    box.appendChild(c);
  }

  function renderFixes(st) {
    var box = $('fixes'); clear(box);
    var fx = st.fixes || [];
    box.hidden = fx.length === 0;
    if (!fx.length) return;
    box.appendChild(el('h2', null, 'Fixes'));
    for (var i = 0; i < fx.length; i++) {
      var c = el('div', 'card');
      c.appendChild(el('h3', null, fx[i].title));
      if (fx[i].description) c.appendChild(el('p', null, fx[i].description));
      box.appendChild(c);
    }
  }

  var FREE_LINES = [
    'Free, forever: the whole program. Checks for holes being actively exploited reach you the same day.',
    'Every other new check reaches the free feed 30 days after subscribers get it.',
    'Personal: $5 a month or $50 a year, one computer. Every new check the day it is verified, plus email support.',
    'Shop: $15 a month, up to 10 of your shop\'s computers, plus 7-day repair seats for customer computers.',
    'Cancel any time: you keep paid updates to the end of the period you paid for, and Creakboard keeps working either way.'
  ];
  function renderPlan(st) {
    var p = st.plan, box = $('plan-info');
    if (!p) return;
    clear(box);
    box.appendChild(el('h2', null, p.title + (p.key ? ' (key ' + p.key + ')' : '')));
    if (p.problem) box.appendChild(el('p', 'verdict', p.problem));
    for (var i = 0; i < p.lines.length; i++) box.appendChild(el('p', 'meta', p.lines[i]));
    if (p.tier === 'free') {
      for (var j = 0; j < FREE_LINES.length; j++) box.appendChild(el('p', 'caps', FREE_LINES[j]));
      box.appendChild(el('p', 'meta', 'Subscribing happens on everysynthetic.org (Stripe takes the card; we never see it). Your key arrives by email: paste it below.'));
    }
    if (p.tier !== 'free' && p.tier !== 'seat') box.appendChild(el('p', null, 'Cancel any time: one click, no questions. You keep paid updates to the end of the period you paid for and are never charged again.'));
    $('btn-subscribe').hidden = p.tier !== 'free';
    var portal = $('btn-portal');
    portal.hidden = p.tier === 'seat';
    portal.textContent = p.tier === 'free' ? 'Already subscribed? Cancel or manage (opens Stripe)' : 'Cancel or manage subscription (opens Stripe)';
    portal.className = p.tier === 'free' ? '' : 'primary';
    $('key-label').textContent = p.tier === 'free' ? 'Paste the key from your email' : 'Replace the key';
    var up = $('btn-updates');
    up.textContent = p.updates_on ? 'Turn daily update checks off' : 'Turn daily update checks on';
    up.dataset.on = p.updates_on ? '1' : '0';
  }

  function renderAi(st) {
    var p = st.plan;
    if (!p) return;
    var on = !!p.ai_connector;
    var stateEl = $('ai-state');
    if (stateEl) stateEl.textContent = on ? 'On. A local MCP client can call creakboard mcp.' : 'Off until you turn it on.';
    var btn = $('btn-ai');
    if (btn) {
      btn.textContent = on ? 'Turn the AI connector off' : 'Turn the AI connector on';
      btn.dataset.on = on ? '1' : '0';
    }
    var d = $('ai-disclaimer');
    if (d && p.ai_disclaimer) d.textContent = p.ai_disclaimer;
    var list = $('ai-calls');
    if (list) {
      clear(list);
      var calls = p.ai_calls || [];
      if (!calls.length) list.appendChild(el('p', 'meta', 'No AI calls yet.'));
      else {
        list.appendChild(el('p', 'meta', 'Recent AI calls (log ' + (p.ai_log || '') + '):'));
        for (var i = 0; i < calls.length; i++) {
          var c = calls[i];
          var t = c.when || when(c.time);
          var extra = (c.error || c.code != null) ? (' error=' + (c.error || '') + ' code=' + (c.code || '')) : '';
          list.appendChild(el('p', 'mono', '#' + c.seq + ' ' + t + ' ' + c.tool + ' client=' + c.client + ' bytes=' + c.result_size + extra));
        }
      }
    }
  }

  function renderAgents(st) {
    var box = $('agents'), data = st.agents || {}, cards = data.cards || [];
    if (!box) return;
    clear(box);
    box.appendChild(el('h2', null, 'AI agents'));
    box.appendChild(el('p', 'meta', data.one_liner || 'Creakboard sees what this agent left on the machine, not what it said.'));
    if (!cards.length) {
      box.appendChild(el('p', 'empty', 'No AI tools found from the configs Creakboard already watches.'));
      return;
    }
    for (var i = 0; i < cards.length; i++) {
      var c = cards[i];
      var card = el('div', 'card agent-card' + (c.full_trust ? ' full-trust' : ''));
      card.appendChild(el('h3', null, c.title || c.id || 'AI tool'));
      if (c.loud && c.loud.length) card.appendChild(el('p', 'loud', c.loud.join('  ')));
      if (c.full_trust && c.full_trust_text) card.appendChild(el('p', 'loud', c.full_trust_text));
      var can = c.can_do || [];
      if (can.length) {
        var ul = el('ul', 'lines');
        for (var j = 0; j < can.length; j++) ul.appendChild(el('li', null, can[j]));
        card.appendChild(ul);
      }
      var tl = c.timeline || [];
      if (tl.length) {
        card.appendChild(el('p', 'mean', 'Since the baseline'));
        var tu = el('ul', 'lines');
        for (var k = 0; k < tl.length; k++) {
          var t = tl[k];
          var words = t.title || t.kind || '';
          var pre = (t.status && words.toLowerCase().indexOf(t.status.toLowerCase()) !== 0) ? t.status + ' ' : '';   // no "changed Changed ..."
          tu.appendChild(el('li', null, (pre + words).trim()));
        }
        card.appendChild(tu);
      }
      card.appendChild(el('p', 'meta', c.one_liner || data.one_liner || ''));
      box.appendChild(card);
    }
  }

  function render(st) {
    ST = st;
    renderStatus(st); renderButtons(st); renderPlan(st); renderAi(st); renderAgents(st); renderFindings(st); renderPosture(st); renderAdvisories(st); renderFixes(st);
    banner(st.notice || '', false);
  }

  function failure(r) {
    if (r.status === -1) return;        // a slow answer is not an error: the caller tries again
    if (r.status === 403 || r.status === 0) banner('This page lost its connection to Creakboard (it was closed or restarted). Open Creakboard again: from the Start menu on Windows, or with creakboard ui.', true);
    else if (r.status === 409) banner('A check is already running.', false);
    else banner((r.data && r.data.error) || 'Something went wrong.', true);
  }
  function load() {
    return api('GET', '/api/state').then(function (r) {
      if (r.status === -1) { setTimeout(load, 1500); return null; }   // slow (Windows, first start): try again quietly
      if (r.status !== 200) { failure(r); return null; }
      render(r.data);
      if (r.data.running) poll();
      else if (!r.data.report && !r.data.error && !autoTried) { autoTried = true; start('/api/check', {}); }
      return r.data;
    });
  }
  function poll() {
    if (timer) return;
    timer = setTimeout(function () {
      timer = null;
      api('GET', '/api/status').then(function (r) {
        if (r.status === -1) { poll(); return; }
        if (r.status !== 200) { failure(r); return; }
        if (r.data.running) poll(); else load();
      });
    }, 800);
  }
  function start(path, body) {
    return api('POST', path, body).then(function (r) {
      if (r.status === 202 || r.status === 409) { load(); } else failure(r);
    });
  }

  $('btn-check').addEventListener('click', function () { banner('', false); start('/api/check', {}); });
  $('btn-baseline').addEventListener('click', function () {
    var first = ST && !ST.baseline.exists;
    $('dlg-title').textContent = first ? 'Take a baseline now?' : 'Make today\'s state the new normal?';
    $('dlg-text').textContent = first
      ? 'A baseline records how this computer looks right now. Later checks report what is different from it. If something was already wrong today, the baseline will contain it, so look at what a check finds first if you can.'
      : 'This makes the current state of this computer the new baseline. Every change that is in it today, including the ones listed on this page, will no longer be reported. Only do this when you have looked at the findings and you expect all of them.';
    $('dlg-yes').textContent = first ? 'Yes, take a baseline' : 'Yes, use the current state as the baseline';
    var d = $('dlg');
    if (d.showModal) d.showModal(); else d.setAttribute('open', '');
  });
  $('btn-subscribe').addEventListener('click', function () {
    api('POST', '/api/open', { where: 'subscribe' }).then(function (r) {
      if (r.status !== 200) failure(r);
      else banner(r.data.opened ? 'Opened everysynthetic.org/creakboard in your browser.' : 'Open everysynthetic.org/creakboard in your browser to subscribe.', false);
    });
  });
  $('btn-portal').addEventListener('click', function () {
    api('POST', '/api/open', { where: 'portal' }).then(function (r) {
      if (r.status !== 200) failure(r);
      else banner(r.data.opened ? 'Opened the Stripe customer portal in your browser.' : 'Could not open the browser. The portal link is in your key email.', false);
    });
  });
  $('btn-key').addEventListener('click', function () {
    var k = $('key-in').value.trim();
    if (!k) { banner('Paste the whole key from the email first. It starts with CB1-.', true); return; }
    api('POST', '/api/licence', { key: k }).then(function (r) {
      if (r.status !== 200) { failure(r); return; }
      $('key-in').value = '';
      load().then(function () { banner(r.data.notice, false); });
    });
  });
  $('btn-updates').addEventListener('click', function () {
    var on = $('btn-updates').dataset.on !== '1';
    api('POST', '/api/updates', { on: on }).then(function (r) {
      if (r.status !== 200) failure(r); else load();
    });
  });
  $('btn-ai').addEventListener('click', function () {
    var on = $('btn-ai').dataset.on !== '1';
    api('POST', '/api/ai', { on: on }).then(function (r) {
      if (r.status !== 200) failure(r); else load();
    });
  });
  $('dlg-no').addEventListener('click', function () { $('dlg').close(); });
  $('dlg-yes').addEventListener('click', function () { $('dlg').close(); banner('', false); start('/api/baseline', { confirm: true }); });
  setInterval(function () { api('GET', '/api/status').then(null, function () {}); }, 60000);
  // Backstop: while a job runs, make sure a poll is always pending, and look again when the page comes back into view
  // (browsers slow timers down for a covered or background window).
  setInterval(function () { if (ST && ST.running && !timer) poll(); }, 3000);
  document.addEventListener('visibilitychange', function () { if (!document.hidden && ST && ST.running) load(); });
  window.addEventListener('focus', function () { if (ST && ST.running) load(); });   // keeps an --exit-when-idle server alive while open
  load();
})();
"""

BODY = """<main>
<h1>Creakboard</h1>
<p class="tag">What changed on this computer since you last looked. Everything stays on this computer.</p>
<div id="banner" class="banner" hidden role="status"></div>
<section id="status" class="card status st-none" aria-live="polite"><h2>Loading...</h2></section>
<div class="actions">
<button id="btn-check" class="primary" type="button">Check now</button>
<button id="btn-baseline" type="button">Accept the current state as the new baseline</button>
</div>
<section id="plan" class="card plan" aria-label="Your plan">
<div id="plan-info"><h2>Your plan</h2></div>
<div class="actions">
<button id="btn-subscribe" class="primary" type="button" hidden>Subscribe (opens everysynthetic.org)</button>
<button id="btn-portal" type="button" hidden>Manage or cancel (opens Stripe)</button>
</div>
<label id="key-label" for="key-in">Paste the key from your email</label>
<input id="key-in" type="text" autocomplete="off" spellcheck="false" placeholder="CB1-...">
<div class="actions">
<button id="btn-key" type="button">Add key</button>
<button id="btn-updates" type="button">Turn daily update checks on</button>
</div>
</section>
<section id="ai" class="card plan" aria-label="AI connector">
<h2>AI connector</h2>
<p id="ai-disclaimer">@@AI_DISCLAIMER@@</p>
<p class="meta" id="ai-state">Off until you turn it on.</p>
<div id="ai-calls"></div>
<div class="actions">
<button id="btn-ai" type="button">Turn the AI connector on</button>
</div>
</section>
<section id="agents" aria-label="AI agents"></section>
<section id="findings" aria-label="Changes found"></section>
<section id="posture" aria-label="Network and radios"></section>
<section id="advisories" aria-label="Advisories"></section>
<section id="fixes" aria-label="Fixes" hidden></section>
<p class="note">Creakboard only reports what differs from your baseline and what it could not look at. It changes nothing on this computer from this page. Its scores come from fixed, hand-written rules and have not been calibrated against real incidents, so expect some noise and some misses.</p>
</main>
<dialog id="dlg" aria-labelledby="dlg-title">
<h2 id="dlg-title">Make today's state the new normal?</h2>
<p id="dlg-text"></p>
<div class="actions"><button id="dlg-no" type="button">Cancel</button><button id="dlg-yes" class="primary" type="button">Yes</button></div>
</dialog>
"""


def _hash(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


def page_csp():
    return ("default-src 'none'; script-src " + _hash(SCRIPT) + "; style-src " + _hash(STYLE) + "; connect-src 'self'; img-src data:; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def render_page(token):
    """The whole document. The token goes into a meta tag, so the script (and its CSP hash) never changes."""
    from .mcp import DISCLAIMER
    if not isinstance(token, str) or not token.replace("-", "").replace("_", "").isalnum():
        raise ValueError("token must be url-safe")
    body = BODY.replace("@@AI_DISCLAIMER@@", DISCLAIMER)
    return ('<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            '<meta name="color-scheme" content="light dark">\n'
            '<meta name="referrer" content="no-referrer">\n'
            '<meta name="creakboard-token" content="' + token + '">\n'
            '<title>Creakboard</title>\n<link rel="icon" href="data:,">\n<style>' + STYLE + '</style>\n</head>\n<body>\n'
            + body + '<script>' + SCRIPT + '</script>\n</body>\n</html>\n')
