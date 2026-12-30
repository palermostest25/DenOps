'use strict'
// ---------------------------------------------------------------- helpers
const $ = (s, el = document) => el.querySelector(s)
const $$ = (s, el = document) => [...el.querySelectorAll(s)]
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]))
const code = v => esc(v).replace(/`([^`]+)`/g, '<code>$1</code>')
const plural = (n, one, many = one + 's') => `${n} ${n === 1 ? one : many}`
const store = { get: k => { try { return localStorage.getItem(k) } catch { return null } }, set: (k, v) => { try { localStorage.setItem(k, v) } catch { } } }
const native = window.webkit?.messageHandlers?.denops ? 'ios' : window.DenOpsNative ? 'android' : ''
let S = null, view = 'overview', offline = false, skew = 0, painted = {}, seq = 0
const cache = {}
const now = () => Date.now() / 1000 + skew
function ago(t) {
  if (!t) return 'never'
  const s = Math.max(0, now() - t)
  for (const [size, name] of [[86400, 'day'], [3600, 'hour'], [60, 'min']]) if (s >= size) { const n = Math.floor(s / size); return `${n} ${name}${n !== 1 && name !== 'min' ? 's' : ''} ago` }
  return 'just now'
}
const span = s => s < 90 ? plural(Math.max(1, Math.round(s)), 'second') : s >= 172800 ? plural(Math.round(s / 86400), 'day') : s >= 5400 ? plural(Math.round(s / 3600), 'hour') : plural(Math.max(1, Math.round(s / 60)), 'minute')
const clock = t => new Date(t * 1000).toLocaleString('en-AU', { timeZone: S?.timezone, weekday: 'short', day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' })
const when = t => new Date(t * 1000).toDateString() === new Date().toDateString() ? new Date(t * 1000).toLocaleTimeString('en-AU', { timeZone: S?.timezone, hour: 'numeric', minute: '2-digit' }) : clock(t)
const size = b => { if (b == null) return '?'; const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']; let i = 0; while (b >= 1000 && i < 5) { b /= 1000; i++ } return `${b >= 100 || i < 2 ? Math.round(b) : b.toFixed(1)} ${u[i]}` }
const WORD = { ok: 'Working', down: 'Down', warn: 'Needs attention', unverified: 'Not proven', affected: 'Affected', maintenance: 'Planned downtime', stopped: 'Stopped on purpose', stale: 'Out of sight', unknown: 'No access', ignored: 'Ignored' }
const VERDICT = { current: ['ok', 'Latest passing build'], 'current-no-ci': ['ok', 'Latest commit, no checks'], 'release-current': ['ok', 'Latest release'], behind: ['warn', 'Behind'], drift: ['warn', 'Off the expected branch'], 'bad-build': ['down', 'Runs a failed build'], pinned: ['quiet', 'Pinned on purpose'], unverified: ['quiet', 'Build not verified'], 'no-revision': ['quiet', 'Build unknown'], error: ['quiet', 'Could not check'] }
const JOB = { queued: ['busy', 'Waiting'], running: ['busy', 'Running'], held: ['warn', 'Paused'], done: ['ok', 'Done'], failed: ['down', 'Failed'], 'rolled-back': ['warn', 'Rolled back'], 'needs-you': ['down', 'Needs you'] }
const ICON = {
  overview: 'M4 12l8-7 8 7M6.5 10.5V19h11v-8.5', services: 'M4 6h16v5H4zM4 13h16v5H4zM7.5 8.5h.01M7.5 15.5h.01', deploys: 'M12 16V5M7.5 9.5L12 5l4.5 4.5M5 15v4h14v-4', agent: 'M5 6h14v10h-8l-4 3.5V16H5zM9 11h.01M12 11h.01M15 11h.01', activity: 'M4 12h4l2.5-6 4 12 2.2-6H20', settings: 'M5 8h9M18 8h1M5 16h1M10 16h9M14 8a2 2 0 104 0 2 2 0 10-4 0M6 16a2 2 0 104 0 2 2 0 10-4 0'
}
const icon = n => `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${ICON[n]}"/></svg>`
const tag = (tone, text) => `<span class="tag ${tone}">${esc(text)}</span>`
const status = s => `<span class="state ${esc(s)}"><i class="dot ${esc(s)}"></i>${esc(WORD[s] || s)}</span>`
const link = (href, text) => /^https:\/\//.test(href || '') ? `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer">${esc(text)}</a>` : ''
const empty = (title, text, action = '') => `<div class="empty"><h3>${esc(title)}</h3><p>${esc(text)}</p>${action}</div>`
const failed = (e, retry) => `<div class="empty bad"><h3>Couldn’t load this</h3><p>${esc(e.message)}</p><button class="button" type="button" data-act="${retry}">Try again</button></div>`
const loading = '<div class="loading" role="status"><i></i><i></i><i></i><span class="sr">Loading</span></div>'

class Problem extends Error { constructor(message, code) { super(message); this.code = code } }
async function api(path, method = 'GET', body) {
  let r
  try {
    r = await fetch(path, { method, credentials: 'same-origin', headers: { ...(body ? { 'Content-Type': 'application/json' } : {}), ...(method !== 'GET' ? { 'X-CSRF-Token': S?.csrf || '' } : {}) }, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(method === 'GET' ? 15000 : 90000) })
  } catch { setOffline(true); throw new Problem('DenOps can’t be reached. Check that you’re on the home network.', 0) }
  setOffline(false)
  const data = await r.json().catch(() => ({}))
  if (r.status === 401 && path !== '/api/login' && path !== '/api/elevate') { signedOut(); throw new Problem('Sign in to continue.', 401) }
  if (r.status === 428) { if (await confirmMe()) return api(path, method, body); throw new Problem('Not confirmed, so nothing was changed.', 428) }
  if (!r.ok) throw new Problem(typeof data.detail === 'string' ? data.detail : `DenOps answered with an error (${r.status}).`, r.status)
  return data
}
function setOffline(v) {
  if (v === offline) return
  offline = v
  document.body.classList.toggle('offline', v)
  banner(); pill()
}
let toastTimer
function toast(text, bad) {
  const t = $('#toast'), host = $('dialog[open]') || document.body
  host.append(t)
  t.textContent = text; t.className = 'toast' + (bad ? ' bad' : ''); t.hidden = false
  clearTimeout(toastTimer); toastTimer = setTimeout(() => { t.hidden = true }, bad ? 7000 : 3500)
}
function paint(el, html) {            // leaves the page alone when nothing changed, so scrolling and focus survive a refresh
  const key = el.id
  if (painted[key] === html && el.innerHTML) return
  const open = $$('details[data-key]', el).filter(d => d.open).map(d => d.dataset.key)
  painted[key] = html
  el.innerHTML = html
  for (const d of $$('details[data-key]', el)) if (open.includes(d.dataset.key)) d.open = true
  for (const m of $$('[data-fill]', el)) m.style.setProperty('--fill', Math.min(100, m.dataset.fill) + '%')
}

// ---------------------------------------------------------------- confirming it is you
let confirming
const nativeWaits = {}
window.denopsNativeReply = (id, ok) => { nativeWaits[id]?.(ok); delete nativeWaits[id] }
function confirmMe() {
  if (native === 'ios') return window.webkit.messageHandlers.denops.postMessage({ type: 'confirm' }).then(Boolean, () => false)
  if (native === 'android') return new Promise(done => { const id = String(++seq); nativeWaits[id] = done; window.DenOpsNative.confirm(id) })
  return new Promise(done => { confirming = done; $('#confirm-error').textContent = ''; $('#confirm-password').value = ''; $('#confirm').showModal(); $('#confirm-password').focus() })
}
$('#confirm-form').addEventListener('submit', async e => {
  e.preventDefault()
  try { await api('/api/elevate', 'POST', { password: $('#confirm-password').value }); endConfirm(true) } catch (x) { $('#confirm-error').textContent = x.message; $('#confirm-password').select() }
})
function endConfirm(ok) { $('#confirm-password').value = ''; if ($('#confirm').open) $('#confirm').close(); confirming?.(ok); confirming = null }
$('#confirm').addEventListener('cancel', () => endConfirm(false))

// ---------------------------------------------------------------- signing in
function show(which) { for (const id of ['boot', 'signin', 'app']) $('#' + id).hidden = id !== which }
function signedOut() {
  S = null
  if ($('#drawer').open) $('#drawer').close()
  if (native) { native === 'ios' ? window.webkit.messageHandlers.denops.postMessage({ type: 'signedOut' }) : window.DenOpsNative.signedOut(); return }
  show('signin'); $('#password').focus()
}
$('#signin-form').addEventListener('submit', async e => {
  e.preventDefault()
  const b = $('#signin-form button'); b.disabled = true; $('#signin-error').textContent = ''
  try { await api('/api/login', 'POST', { password: $('#password').value, name: browserName() }); $('#password').value = ''; await refresh() } catch (x) { $('#signin-error').textContent = x.message } finally { b.disabled = false }
})
function browserName() {
  const u = navigator.userAgent, b = /Edg\//.test(u) ? 'Edge' : /Chrome\//.test(u) ? 'Chrome' : /Firefox\//.test(u) ? 'Firefox' : /Safari\//.test(u) ? 'Safari' : 'Browser'
  return b + ' on ' + (/iPhone/.test(u) ? 'iPhone' : /iPad/.test(u) ? 'iPad' : /Android/.test(u) ? 'Android' : /Mac/.test(u) ? 'Mac' : /Windows/.test(u) ? 'Windows' : 'Linux')
}

// ---------------------------------------------------------------- frame
const snoozed = i => i.snooze_until && i.snooze_until > now()
const urgent = () => S.incidents.filter(i => i.severity !== 'low' && !snoozed(i))
function theme(t) { document.documentElement.dataset.theme = t; $('meta[name=theme-color]').content = t === 'paper' ? '#f2f3ee' : '#121618'; store.set('theme', t); if (native === 'android') window.DenOpsNative.theme?.(t); if (native === 'ios') window.webkit.messageHandlers.denops.postMessage({ type: 'theme', theme: t }).catch(() => { }) }
theme(store.get('theme') === 'paper' ? 'paper' : 'studio')
function nav() {
  const n = { overview: urgent().length || S.questions.length + S.plans.length, services: (S.counts.down || 0) + (S.counts.warn || 0), deploys: S.plans.length + S.jobs.length, agent: 0, activity: 0 }
  const items = [['overview', 'Overview'], ['services', 'Services'], ['deploys', 'Deploys'], ['agent', 'Agent'], ['activity', 'Activity']]
  const html = where => items.map(([id, text]) => `<a href="#${id}" class="${view === id ? 'active' : ''}" ${view === id ? 'aria-current="page"' : ''}>${icon(id)}<span>${text}</span>${n[id] ? (where === 'rail' ? `<b class="count ${id === 'overview' && urgent().length ? 'hot' : ''}">${n[id]}</b>` : `<i class="tabdot ${id === 'overview' && urgent().length ? 'hot' : ''}"></i><span class="sr">${n[id]} waiting</span>`) : ''}</a>`).join('')
  paint($('#rail-nav'), html('rail')); paint($('#tab-nav'), html('tabs'))
  $('#rail-stop').textContent = S.settings.automation ? 'Stop automation' : 'Resume automation'
  $('.rail-settings').classList.toggle('active', view === 'settings')
}
function pill() {
  let tone = 'ok', text = 'All clear'
  const u = S ? urgent().length : 0
  if (offline) [tone, text] = ['stale', 'Offline']
  else if (!S) return
  else if (!S.healthy) [tone, text] = ['warn', 'Starting up']
  else if (u) [tone, text] = [S.incidents.some(i => !snoozed(i) && ['critical', 'high'].includes(i.severity)) ? 'down' : 'warn', plural(u, 'problem')]
  else if (S.sleep) [tone, text] = ['maintenance', 'Planned sleep']
  else if (S.counts.down && !S.incidents.length) [tone, text] = ['warn', 'Checking']
  else if (!proven()) [tone, text] = ['unverified', 'Nothing proven yet']
  for (const p of $$('.status-pill')) { $('.dot', p).className = 'dot ' + tone; $('.status-text', p).textContent = text; p.setAttribute('aria-label', `Status: ${text}. Open details`) }
}
const proven = () => S.counts.ok || 0
function banner() {
  const b = $('#banner')
  const text = offline ? `Offline. This is what DenOps knew ${S ? ago(S.now) : 'earlier'}, not what is true now.` : S && !S.settings.automation ? 'Automation is stopped. DenOps still watches and alerts, but changes nothing.' : ''
  b.hidden = !text
  if (text) paint(b, `<span>${esc(text)}</span>` + (offline ? '<button class="button small" data-act="retry" type="button">Try again</button>' : '<button class="button small" data-act="automation" type="button">Resume</button>'))
}

// ---------------------------------------------------------------- overview
const mark = sev => ({ critical: 'down', high: 'down', medium: 'warn', low: 'quiet' }[sev])
const incidentRow = i => `<a class="row issue ${mark(i.severity)}" href="#incident/${i.id}"><span class="grow"><strong>${esc(i.title)}</strong><small>${esc(i.cause)}</small>${i.affected.length ? `<small class="also">Also affected: ${esc(i.affected.slice(0, 4).join(', '))}${i.affected.length > 4 ? ` and ${i.affected.length - 4} more` : ''}</small>` : ''}</span><time>${snoozed(i) ? 'snoozed to ' + esc(clock(i.snooze_until)) : ago(i.opened_at)}</time></a>`
const planRow = p => `<a class="row" href="#plan/${p.id}"><span class="grow"><strong>${esc(p.title)}</strong><small>${esc(p.host)}${p.why ? ' · ' + esc(p.why) : p.images[0] ? ' · ' + esc(p.images[0]) : ''}</small></span>${p.state === 'blocked' ? tag('down', 'Can’t run') : tag('busy', p.origin.startsWith('device') || p.origin.startsWith('telegram') ? 'Your plan' : 'Suggested')}</a>`
const jobRow = j => `<a class="row" href="#job/${j.id}"><span class="grow"><strong>${esc(j.title)}</strong><small>${esc(agentName(j.target))}${j.error ? ' · ' + esc(j.error) : ''}</small></span>${tag(...(JOB[j.state] || ['quiet', j.state]))}<time>${ago(j.created_at)}</time></a>`
const questionCard = q => `<div class="question"><small>${esc(q.project_title)} · ${ago(q.asked_at)}</small><p>${esc(q.text)}</p><div class="answers">${q.options.map(([o, t], i) => `<button class="button ${i ? '' : 'primary'}" type="button" data-act="answer" data-id="${q.id}" data-option="${o}">${esc(t)}</button>`).join('')}</div></div>`
const projectRow = p => `<div class="row"><span class="grow"><strong>${esc(p.title)}</strong><small>${p.text ? esc(p.text) + ' · ' : ''}${p.kind === 'winddown' ? `${p.off} off, ${p.kept} kept · ` : ''}${p.next_at ? 'next ' + clock(p.next_at) : ''}</small></span><button class="button small" type="button" data-act="end-project" data-id="${p.id}">End</button></div>`
const meter = (label, used, total) => total ? `<div class="meter ${used / total >= .9 ? 'hot' : ''}"><span>${label}</span><b class="bar" data-fill="${(used / total * 100).toFixed(1)}"></b><em>${Math.round(used / total * 100)}%</em></div>` : ''
function overview() {
  const u = urgent(), rest = S.incidents.filter(i => !u.includes(i)), missing = S.collectors.filter(c => c.state === 'missing'), c = S.counts
  const total = Object.values(c).reduce((a, b) => a + b, 0), blind = (c.stale || 0) + (c.unknown || 0)
  const head = u.length ? `${plural(u.length, 'thing')} ${u.length === 1 ? 'needs' : 'need'} attention` : S.questions.length ? `${plural(S.questions.length, 'question')} for you` : S.plans.length ? `${plural(S.plans.length, 'plan')} waiting for you` : c.down && !S.incidents.length ? 'Checking a problem' : total && proven() ? 'Nothing needs you' : 'Still finding out'
  const chip = (n, s, text) => n ? `<a class="chip" href="#services/${s}"><i class="dot ${s}"></i>${n} ${text}</a>` : ''
  return `<div class="page-head"><h1>${head}</h1><p class="sub">${S.sleep ? esc(S.sleep) : `Checked ${ago(Math.max(0, ...S.collectors.map(x => x.last_ok || 0)))}`}</p></div>
  <div class="chips">${chip(c.ok, 'ok', 'proven working')}${chip(c.down, 'down', 'down')}${chip(c.affected, 'affected', 'affected')}${chip(c.warn, 'warn', 'need attention')}${chip(c.unverified, 'unverified', 'not proven')}${chip(c.maintenance, 'maintenance', 'in planned downtime')}${chip(blind, c.stale ? 'stale' : 'unknown', 'out of sight')}</div>
  ${u.length ? `<section class="attention" aria-label="Needs attention"><h2>Needs attention</h2>${u.map(incidentRow).join('')}</section>` : ''}
  ${S.questions.length ? `<section aria-label="Questions for you"><h2>Questions for you</h2>${S.questions.map(questionCard).join('')}</section>` : ''}
  ${S.jobs.length ? `<section><h2>Happening now</h2><div class="list">${S.jobs.map(jobRow).join('')}</div></section>` : ''}
  ${S.plans.length ? `<section><h2>Waiting for your yes</h2><div class="list">${S.plans.map(planRow).join('')}</div></section>` : ''}
  ${S.hosts.length ? `<section><h2>Machines</h2><div class="list hosts">${S.hosts.map(h => `<a class="row host" href="#service/${esc(h.id)}"><span class="grow"><strong>${esc(h.name)}</strong><small>${esc(h.status_reason)}</small></span><span class="meters">${h.attrs.cpu != null ? meter('CPU', h.attrs.cpu, 100) : ''}${meter('Memory', h.attrs.mem_used, h.attrs.mem_total)}${meter('Disk', h.attrs.disk_used, h.attrs.disk_total)}</span>${status(h.status)}</a>`).join('')}</div></section>` : ''}
  ${missing.length ? `<section><h2>DenOps can’t see everything yet</h2><div class="list">${missing.map(m => `<a class="row" href="#settings/connections"><span class="grow"><strong>${esc(label(m.name))}</strong><small>${esc(m.error)}</small></span>${tag('quiet', 'No access')}</a>`).join('')}</div></section>` : ''}
  ${rest.length ? `<details class="fold" data-key="minor"><summary>${plural(rest.length, 'minor or snoozed item')}</summary><div class="list">${rest.map(incidentRow).join('')}</div></details>` : ''}
  ${!total ? empty('No inventory yet', 'DenOps fills this in as its first checks finish. If it stays empty, add what to watch to lab.yaml.') : ''}`
}
const label = n => ({ static: 'Listed machines', proxmox: 'Proxmox', truenas: 'TrueNAS', rackpilot: 'RackPilot', prometheus: 'Prometheus', github: 'GitHub' }[n] || (n.startsWith('docker-') ? 'Docker on ' + n.slice(7) : n))

// ---------------------------------------------------------------- services
let filter = 'all', query = ''
const FILTERS = [['all', 'All'], ['problem', 'Problems'], ['ok', 'Working'], ['unverified', 'Not proven'], ['blind', 'Out of sight'], ['stopped', 'Stopped'], ['maintenance', 'Planned']]
const inFilter = (s, f) => f === 'all' ? s !== 'ignored' : f === 'problem' ? ['down', 'warn', 'affected'].includes(s) : f === 'blind' ? ['stale', 'unknown'].includes(s) : s === f
function services(rows) {
  const by = Object.fromEntries(rows.map(r => [r.id, r])), q = query.trim().toLowerCase()
  const hits = rows.filter(r => inFilter(r.status, filter) && (!q || (r.name + ' ' + (r.project || '') + ' ' + r.kind).toLowerCase().includes(q)))
  const groups = {}
  const top = r => { for (let i = 0; i < 6 && by[r.parent]; i++) r = by[r.parent]; return r }, parents = new Set(rows.map(r => r.parent))
  for (const r of hits) { const g = r.kind === 'container' && by[r.parent] ? by[r.parent] : top(r); (groups[parents.has(g.id) ? g.name : 'On their own'] ||= []).push(r) }
  const order = { down: 0, affected: 1, warn: 2, stale: 3, unknown: 4, unverified: 5, maintenance: 6, ok: 7, stopped: 8, ignored: 9 }
  $('#service-filters').innerHTML = FILTERS.map(([id, text]) => { const n = rows.filter(r => inFilter(r.status, id)).length; return id === 'all' || n ? `<button type="button" class="tab" data-act="filter" data-id="${id}" aria-pressed="${filter === id}">${text} <b>${n}</b></button>` : '' }).join('')
  return Object.entries(groups).sort((a, b) => a[0] === 'On their own' ? 1 : b[0] === 'On their own' ? -1 : a[0].localeCompare(b[0])).map(([name, rs]) => `<section><h2>${esc(name)} <small>${rs.length}</small></h2><div class="list">${rs.sort((a, b) => order[a.status] - order[b.status] || a.name.localeCompare(b.name)).map(r => `<a class="row" href="#service/${esc(r.id)}"><span class="grow"><strong>${esc(r.name)}</strong><small>${esc(r.reason)}</small></span>${VERDICT[r.verdict] && ['warn', 'down'].includes(VERDICT[r.verdict][0]) ? tag(...VERDICT[r.verdict]) : ''}${status(r.status)}</a>`).join('')}</div></section>`).join('')
    || (rows.length ? empty('Nothing matches', 'Try another filter or a shorter search.', '<button class="button" type="button" data-act="clear-filter">Show everything</button>') : empty('No inventory yet', 'DenOps lists things here after its first checks.'))
}

// ---------------------------------------------------------------- deploys
let part = 'deploys'
const CI = { passed: ['ok', 'Checks pass'], failed: ['down', 'Checks fail'], running: ['busy', 'Checks running'], none: ['quiet', 'No result'], absent: ['quiet', 'No checks'], unchecked: ['quiet', 'Not read yet'] }
function deploys(d, repos) {
  const seg = `<div class="seg" role="group" aria-label="Show"><button type="button" data-act="part" data-id="deploys" aria-pressed="${part === 'deploys'}">Deployments</button><button type="button" data-act="part" data-id="repos" aria-pressed="${part === 'repos'}">Repositories</button></div>`
  const head = `<div class="page-head split"><h1>Deploys</h1><button class="button primary" type="button" data-act="new-deploy">Deploy something</button></div>${seg}`
  if (part === 'repos') {
    const gh = S.collectors.find(c => c.name === 'github')
    if (!repos.length) return head + (gh?.state === 'missing' ? empty('GitHub isn’t connected', gh.error, '<a class="button" href="#settings/connections">Connect GitHub</a>') : gh?.state === 'error' ? empty('GitHub can’t be read', gh.error, '<button class="button" type="button" data-act="retry">Try again</button>') : empty('Reading your repositories', 'The first pass takes a minute or two.'))
    const live = repos.filter(r => r.links.length), rest = repos.filter(r => !r.links.length && !r.archived), row = r => `<div class="row repo"><span class="grow"><strong>${link('https://github.com/' + r.name, r.name.split('/')[1])}${r.private ? ' <small class="inline">private</small>' : ''}</strong><small>${esc(r.branch)} ${esc(r.head)}${r.release ? ' · release ' + esc(r.release) : ''}${r.error ? ' · ' + esc(r.error) : ''}</small>${r.links.map(l => `<a class="sublink" href="#service/${esc(l.asset)}"><i class="dot ${esc(l.status)}"></i><span><b>${esc(l.name)}</b> ${esc(l.text || '')}</span></a>`).join('')}</span>${r.ci_url ? `<a class="tagline" href="${esc(r.ci_url)}" target="_blank" rel="noopener noreferrer">${tag(...CI[r.ci])}</a>` : tag(...CI[r.ci])}</div>`
    return head + (live.length ? `<section><h2>Running at home</h2><div class="list">${live.map(row).join('')}</div></section>` : '') + `<section><h2>No deployment found <small>${rest.length}</small></h2><div class="list">${rest.map(row).join('')}</div></section>`
  }
  const known = new Set(d.services.map(s => s.name))
  return head + (d.plans.length ? `<section><h2>Waiting for your yes</h2><div class="list">${d.plans.map(planRow).join('')}</div></section>` : '') +
    (d.services.length ? `<section><h2>Installed by DenOps</h2><div class="list">${d.services.map(s => `<div class="row"><span class="grow"><strong>${esc(s.name)}</strong><small>${esc(agentName(s.target))} · installed ${ago(s.installed_at)}</small></span><button class="button small" type="button" data-act="manage" data-target="${esc(s.target)}" data-id="${esc(s.name)}">Manage</button></div>`).join('')}</div></section>` : '') +
    `<section><h2>History</h2>${d.jobs.length ? `<div class="list">${d.jobs.map(jobRow).join('')}</div>` : empty('No deployments yet', 'Install something from a repository, an image or a compose file. You see the full plan before anything runs.')}</section>` +
    `<section><h2>Catalogue</h2><div class="list">${d.catalog.filter(t => !known.has(t.id)).map(t => `<div class="row"><span class="grow"><strong>${esc(t.name)}</strong><small>${esc(t.why)}</small></span><button class="button small" type="button" data-act="template" data-id="${esc(t.id)}">Plan it</button></div>`).join('') || empty('Everything here is installed', 'Nothing left to suggest.')}</div></section>`
}
const agentName = id => S.agents.find(a => a.id === id)?.name || id

// ---------------------------------------------------------------- agent
const ASK = ['What’s broken?', 'What broke overnight?', 'How are my backups?', 'What are you working on?']
let lastActions = []
function chatHtml(rows) {
  return rows.length ? rows.map((m, i) => `<div class="bubble ${m.role === 'you' ? 'me' : ''}"><p>${esc(m.text)}</p>${(m.links || []).filter(l => l.href?.startsWith('#')).map(l => `<a class="chip" href="${esc(l.href)}">${esc(l.label)}</a>`).join('')}${i === rows.length - 1 ? lastActions.filter(a => a.answer).map(a => `<button class="chip" type="button" data-act="answer" data-id="${esc(a.answer.split(':')[0])}" data-option="${esc(a.answer.split(':')[1])}">${esc(a.label)}</button>`).join('') + lastActions.filter(a => a.say).map(a => `<button class="chip" type="button" data-act="ask" data-id="${esc(a.say)}">${esc(a.label)}</button>`).join('') : ''}</div>`).join('') : empty('Ask about your lab', S.ai ? 'Say what you want in your own words: deploy something, turn something off, or go through a machine bit by bit.' : 'Common questions work without AI. Answers come from measurements, not guesses.')
}
function rules() {
  const p = S.settings.policies, on = S.settings.automation
  const rule = (t, k, title, text) => `<label class="switch"><span><strong>${title}</strong><small>${text}</small></span><input type="checkbox" data-act="rule" data-target="${esc(t)}" data-id="${k}" ${p[t][k] ? 'checked' : ''}><i></i></label>`
  return `<section class="stop ${on ? '' : 'off'}"><div><h2>${on ? 'Automation is on' : 'Automation is stopped'}</h2><p>${on ? 'DenOps acts only where a rule below allows it. Everything else waits for you.' : 'Nothing changes on any host. Watching and alerts continue.'}</p></div><button class="button ${on ? 'danger' : 'primary'}" type="button" data-act="automation">${on ? 'Stop everything' : 'Resume'}</button></section>
  ${S.projects.length ? `<section><h2>Ongoing</h2><div class="list">${S.projects.map(projectRow).join('')}</div></section>` : ''}
  ${S.scopes.length ? S.scopes.map(a => `<section><h2>Rules for ${esc(a.name)} ${a.installs && !S.agents.find(x => x.id === a.id)?.connected ? '<small>not connected</small>' : ''}</h2><div class="list pad">${a.fixes ? rule(a.id, 'auto_fix', 'Fix what breaks', `${a.id === 'proxmox' ? 'Start a guest that stopped by itself.' : 'Start or restart a service that stopped working.'} At most ${p[a.id].max_per_day} times a day each, ${span(p[a.id].cooldown)} apart. Never what you turned off, or what’s on your hands-off list.`) : ''}${a.installs ? rule(a.id, 'auto_restart', 'Restart what DenOps installed', `If a check fails. At most ${p[a.id].max_per_day} times a day, ${span(p[a.id].cooldown)} apart.`) + rule(a.id, 'auto_update', 'Roll out your own passing builds', 'Only images built from your repositories whose checks passed. A bad one is rolled back.') + rule(a.id, 'auto_install', 'Install approved suggestions', 'Only the catalogue entries you approve below, inside the limits.') : ''}</div></section>`).join('') : `<section>${empty('No executor connected', 'DenOps can watch but not change anything until an executor runs on a Docker host.')}</section>`}
  <section><h2>Approved for unattended install</h2><div class="list pad" id="approvals">${loading}</div></section>
  <section><h2>Limits</h2><div class="list pad"><p class="note">New services may use up to ${S.settings.limits.memory_mb} MB of memory and ${S.settings.limits.cpus} CPUs, on ports ${S.settings.limits.ports.join('–')}, ${S.settings.limits.max_installs} at most. They can never get host access, extra privileges or the Docker socket. Each host enforces this itself.</p></div></section>`
}

// ---------------------------------------------------------------- activity
let feed = 'all'
function activity(d) {
  const seg = `<div class="seg" role="group" aria-label="Show">${[['all', 'Everything'], ['incidents', 'Incidents'], ['audit', 'Audit trail']].map(([id, t]) => `<button type="button" data-act="feed" data-id="${id}" aria-pressed="${feed === id}">${t}</button>`).join('')}</div>`
  const href = r => r.kind === 'incident' ? '#incident/' + r.ref : r.kind === 'job' ? '#job/' + r.ref : r.kind === 'plan' ? '#plan/' + r.ref : r.kind === 'asset' ? '#service/' + r.ref : ''
  const days = rows => { let last = ''; return rows.map(r => { const day = new Date(r.at * 1000).toLocaleDateString('en-AU', { timeZone: S.timezone, weekday: 'long', day: 'numeric', month: 'long' }); const h = day !== last ? `<h2 class="day">${day}</h2>` : ''; last = day; const t = new Date(r.at * 1000).toLocaleTimeString('en-AU', { timeZone: S.timezone, hour: 'numeric', minute: '2-digit' }); const inner = `<time>${t}</time><span class="grow">${esc(r.message ?? '')}${r.action ? `<strong>${esc(r.action)}</strong><small>${esc(r.actor)} ${esc(r.detail === '{}' ? '' : r.detail)}</small>` : ''}</span>`; const url = r.kind ? href(r) : ''; return h + (url ? `<a class="event ${esc(r.level || '')}" href="${esc(url)}">${inner}</a>` : `<div class="event ${esc(r.level || '')}">${inner}</div>`) }).join('') }
  const rows = d.rows
  return `<div class="page-head"><h1>Activity</h1></div>${seg}${feed === 'audit' ? `<p class="note">${d.intact ? 'The trail is complete: no entry was changed or removed.' : 'The trail has been altered. An entry was changed or removed outside DenOps.'}</p>` : ''}${rows.length ? feed === 'incidents' ? `<div class="list">${rows.map(i => `<a class="row issue ${i.state === 'open' ? mark(i.severity) : 'done'}" href="#incident/${i.id}"><span class="grow"><strong>${esc(i.title)}</strong><small>${i.state === 'open' ? 'Open since ' + clock(i.opened_at) : `${clock(i.opened_at)}, recovered after ${span(i.resolved_at - i.opened_at)}`}</small></span>${i.state === 'open' ? tag(mark(i.severity), 'Open') : tag('ok', 'Recovered')}</a>`).join('')}</div>` : `<div class="feed">${days(rows)}</div>` : empty('Nothing here yet', 'Changes, incidents and deployments show up as they happen.')}${rows.length >= 50 ? '<div class="more"><button class="button" type="button" data-act="older">Older</button></div>' : ''}`
}

// ---------------------------------------------------------------- settings
function settings(conn, devices) {
  const t = S.telegram, tz = S.timezone, push = 'PushManager' in window && 'serviceWorker' in navigator, standalone = matchMedia('(display-mode: standalone)').matches || navigator.standalone
  const iosTab = /iPhone|iPad/.test(navigator.userAgent) && !standalone && !native
  return `<div class="page-head"><h1>Settings</h1></div>
  <section id="set-connections"><h2>Connections</h2><p class="note">Values are encrypted on the server and can be replaced or removed, never read back.</p><div class="list">${conn.map(c => `<div class="row"><span class="grow"><strong>${esc(c.label)}</strong><small>${c.file ? 'Provided by a file on the server' : c.set ? 'Saved ' + ago(c.set_at) : esc(HELP[c.name]?.need || 'Not set')}</small></span>${c.set ? tag('ok', 'Saved') : ''}${c.file ? '' : `<button class="button small" type="button" data-act="connect" data-id="${c.name}">${c.set ? 'Change' : 'Add'}</button>`}</div>`).join('')}</div></section>
  <section id="set-coverage"><h2>What DenOps reads</h2><div class="list">${S.collectors.map(c => `<div class="row"><span class="grow"><strong>${esc(label(c.name))}</strong><small>${c.state === 'ok' ? plural(c.assets, 'item') + ', read ' + ago(c.last_ok) : esc(c.error || 'Waiting for the first read')}${c.state === 'error' && c.last_ok ? '. Last worked ' + ago(c.last_ok) : ''}</small></span>${tag(c.state === 'ok' ? 'ok' : c.state === 'error' ? 'down' : 'quiet', { ok: 'Fresh', error: 'Failing', missing: 'No access', pending: 'Waiting' }[c.state] || c.state)}</div>`).join('') || empty('Nothing yet', 'Sources appear after the first pass.')}</div></section>
  <section id="set-telegram"><h2>Telegram</h2><div class="list pad">${!t.token ? '<p>Create a bot with @BotFather, save its token under Connections, then pair it here.</p>' : t.owner ? `<p>Paired with ${esc(t.owner.name)} (ID ${esc(t.owner.user)}). Everyone else is ignored.</p><button class="button" type="button" data-act="tg-unpair">Unpair</button>` : t.pending?.user ? `<p><strong>${esc(t.pending.name)}</strong>${t.pending.username ? ' @' + esc(t.pending.username) : ''} wants to pair. Their numeric ID is <strong>${esc(t.pending.user)}</strong>.</p><div class="row-end"><button class="button" type="button" data-act="tg-pair">Start again</button><button class="button primary" type="button" data-act="tg-confirm" data-id="${esc(t.pending.user)}">That’s me</button></div>` : '<p>The bot is ready. Pair it with your private chat.</p><button class="button primary" type="button" data-act="tg-pair">Get a pairing code</button>'}<div id="tg-code"></div></div></section>
  <section id="set-alerts"><h2>Alerts</h2><div class="list pad">${native ? '<p class="note">This app checks for alerts in the background. Your phone decides how often, so use Telegram or ntfy for urgent ones.</p>' : iosTab ? '<p class="note">To get notifications on iPhone, open the Share menu, choose Add to Home Screen, then open DenOps from there.</p>' : push ? `<label class="switch"><span><strong>Notifications on this device</strong><small>Problems, material changes and recoveries</small></span><input type="checkbox" data-act="push" ${S.device.push ? 'checked' : ''}><i></i></label>` : '<p class="note">This browser can’t show notifications here. They need the DenOps certificate to be trusted.</p>'}
    <label class="switch"><span><strong>Morning summary</strong><small>Once a day, ${esc(tz)} time</small></span><input type="checkbox" data-act="digest" ${S.settings.digest ? 'checked' : ''}><i></i></label>${S.settings.digest ? `<label class="inline-field">Send at <select data-act="digest-hour">${[...Array(24).keys()].map(h => `<option value="${h}" ${h === S.settings.digest_hour ? 'selected' : ''}>${h % 12 || 12} ${h < 12 ? 'am' : 'pm'}</option>`).join('')}</select></label>` : ''}<button class="button" type="button" data-act="test-alert">Send a test alert</button></div></section>
  <section id="set-windows"><h2>Planned maintenance</h2><div class="list">${S.windows.map(w => `<div class="row"><span class="grow"><strong>${w.scope === 'all' ? 'Everything' : esc(w.scope.split('/').pop())}</strong><small>Until ${clock(w.end)}</small></span><button class="button small" type="button" data-act="end-window" data-id="${w.id}">End now</button></div>`).join('')}<div class="row"><span class="grow"><strong>Silence everything</strong><small>For work on the whole lab. RackPilot’s sleep times are followed automatically.</small></span><button class="button small" type="button" data-act="window" data-id="all">Start</button></div></div></section>
  <section id="set-devices"><h2>Phones and browsers</h2><div class="list">${devices.map(d => `<div class="row"><span class="grow"><strong>${esc(d.name)}${d.me ? ' (this one)' : ''}</strong><small>Last used ${ago(d.seen_at)}</small></span>${d.me ? '' : `<button class="button small danger" type="button" data-act="revoke" data-id="${d.id}">Remove</button>`}</div>`).join('')}</div><button class="button" type="button" data-act="pair-phone">Add the phone app</button></section>
  <section id="set-look"><h2>Look</h2><div class="seg" role="group" aria-label="Theme"><button type="button" data-act="theme" data-id="studio" aria-pressed="${document.documentElement.dataset.theme === 'studio'}">Studio dark</button><button type="button" data-act="theme" data-id="paper" aria-pressed="${document.documentElement.dataset.theme === 'paper'}">Paper light</button></div></section>
  <section><h2>This session</h2><p class="note">DenOps ${esc(S.version)}. ${S.heartbeat ? 'An outside observer will tell you if DenOps goes silent.' : 'No outside observer is set, so nothing tells you if the whole rack goes dark.'}</p><button class="button" type="button" data-act="logout">Sign out</button></section>`
}
const HELP = {
  'github-token': { need: 'To match running apps with your builds', how: 'On GitHub: Settings → Developer settings → Fine-grained tokens. Choose all repositories and give read-only access to Contents, Actions and Metadata.' },
  'proxmox-token': { need: 'To see guests, storage and guest backups', how: 'A token for a user with only the PVEAuditor role, written as user@pve!name=secret.' },
  'truenas-key': { need: 'To see apps, pools, snapshots and replication', how: 'An API key for a user that can only read apps, pools, snapshot and replication tasks, and alerts.' },
  'rackpilot-token': { need: 'So planned sleep isn’t reported as an outage', how: 'In RackPilot: Cooler → Service tokens. DenOps only ever reads the schedule.' },
  'telegram-token': { need: 'To talk to DenOps from Telegram', how: 'Message @BotFather, send /newbot, and paste the token here. Use a bot nothing else uses.' },
  'ai-key': { need: 'Optional. Lets you talk to DenOps in your own words', how: 'A key for the gateway named in lab.yaml. It sees your messages, service names and states, and never approves or runs anything.' },
  'ntfy-url': { need: 'Optional. Alerts through an ntfy topic', how: 'The full https:// address of a private topic.' }, 'ntfy-token': { need: 'Only if that topic needs a sign-in', how: 'An access token for the ntfy topic.' },
  'heartbeat-url': { need: 'Tells you when DenOps itself goes silent', how: 'A check address from healthchecks.io, or a private https://ntfy.sh/… topic that you follow on your phone. It must live outside your home.' }
}

// ---------------------------------------------------------------- drawers
let drawer = null, drawerSeq = 0
function openDrawer(title) { $('#drawer-title').textContent = title; if (!$('#drawer').open) { $('#drawer').showModal(); $('#drawer-body').scrollTop = 0 } }
function foot(html) { const f = $('#drawer-foot'); f.hidden = !html; paint(f, html) }
function closeDrawer() { if (drawer) { drawer = null; if (location.hash.slice(1).split('/')[0] !== view) history.replaceState(null, '', '#' + view) } if ($('#drawer').open) $('#drawer').close(); painted['drawer-body'] = painted['drawer-foot'] = null }
$('#drawer').addEventListener('close', closeDrawer)
$('#drawer').addEventListener('click', e => { if (e.target === $('#drawer')) closeDrawer() })
const facts = rows => `<dl>${rows.filter(r => r && r[1] != null && r[1] !== '').map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${v}</dd></div>`).join('')}</dl>`
const evidence = rows => `<ul class="evidence">${rows.map(e => `<li class="${e.ok === true ? 'ok' : e.ok === false ? 'down' : ''}"><span>${esc(e.text)}</span><small>${e.at ? ago(e.at) : ''} ${link(e.url, 'Open')}</small></li>`).join('')}</ul>`
const timeline = rows => `<ol class="timeline">${rows.map(r => `<li class="${esc(r.level)}"><time>${when(r.at)}</time><span>${esc(r.message)}</span></li>`).join('')}</ol>`

const DRAW = {
  async incident(id) {
    const i = await api('/api/incident/' + encodeURIComponent(id)), open = i.state === 'open'
    return {
      title: i.title, body: `<p class="lead">${open ? tag(mark(i.severity), { critical: 'Critical', high: 'Serious', medium: 'Needs attention', low: 'Minor' }[i.severity]) : tag('ok', 'Recovered')} <span>${open ? 'Started ' + ago(i.opened_at) : `Lasted ${span(i.resolved_at - i.opened_at)}`}${snoozed(i) ? ', snoozed until ' + clock(i.snooze_until) : ''}</span></p>
      <h3>Why</h3><p>${esc(i.cause)}</p>${i.affected.length ? `<h3>Also affected</h3><p>${esc(i.affected.join(', '))}</p>` : ''}<h3>Evidence</h3>${evidence(i.evidence)}
      ${open ? `<h3>What to do</h3>${i.diagnosis ? `<p>${esc(i.diagnosis)} <small>(from AI, reading the evidence)</small></p>` : ''}<p>${esc(i.fix.text || '')} ${link(i.fix.url, 'Open on GitHub')}</p>` : ''}
      ${i.job ? `<a class="row boxed" href="#job/${i.job.id}"><span class="grow"><strong>Fix in progress</strong></span>${tag(...(JOB[i.job.state] || ['quiet', i.job.state]))}</a>` : i.plan?.state === 'proposed' ? planRow(i.plan) : ''}
      <h3>Timeline</h3>${timeline(i.timeline)}${i.asset ? `<p><a href="#service/${esc(i.asset)}">See everything about it</a></p>` : ''}`,
      foot: open ? `${i.fix.action && !i.job ? `<button class="button primary" type="button" data-act="fix" data-id="${i.id}">${i.fix.action === 'start' ? 'Plan the start' : 'Plan the restart'}</button>` : ''}${snoozed(i) ? `<button class="button" type="button" data-act="snooze" data-id="${i.id}" data-hours="0">End snooze</button>` : `<span class="snooze" role="group" aria-label="Snooze"><span>Snooze</span>${[[1, '1 h'], [4, '4 h'], [24, '1 day'], [168, '1 week']].map(([h, t]) => `<button class="button small" type="button" data-act="snooze" data-id="${i.id}" data-hours="${h}">${t}</button>`).join('')}</span>`}` : ''
    }
  },
  async service(id) {
    const s = await api('/api/service/' + encodeURIComponent(id).replace(/%2F/g, '/').replace(/%3A/g, ':')), a = s.attrs, t = s.link?.trace, v = t && VERDICT[t.verdict]
    return {
      title: s.name, body: `<p class="lead">${status(s.status)} <span>for ${span(now() - s.status_since)}</span></p><p>${esc(s.status_reason)}</p>
      ${s.incidents.filter(i => i.state === 'open').map(i => `<a class="row boxed" href="#incident/${i.id}"><span class="grow"><strong>${esc(i.title)}</strong></span>${tag('down', 'Open')}</a>`).join('')}
      <h3>Checks</h3>${s.probes.length ? evidence(s.probes.map(p => ({ text: `${p.kind === 'web' ? 'Web' : p.kind.toUpperCase()} ${p.target}: ${p.detail || 'not checked yet'}${p.latency_ms && p.ok ? `, ${Math.round(p.latency_ms)} ms` : ''}`, ok: p.checked_at ? !!p.ok : undefined, at: p.checked_at }))) : '<p class="note">Nothing checks whether this works. Only its running state is known.</p>'}
      ${t ? `<h3>Build</h3><p>${v ? tag(...v) : ''} ${esc(t.text)}</p>${facts([['Repository', link('https://github.com/' + s.link.repo, s.link.repo)], ['Expected branch', t.ref ? esc(t.ref) + (t.ref_inferred ? ' <small>(from the build)</small>' : '') : ''], ['Running', t.running?.sha ? `<code>${esc(t.running.sha.slice(0, 12))}</code> <small>from its ${esc(t.running.from)}, ${ago(t.running.at)}</small>` : ''], ['Its checks', t.build ? (CI[t.build] || ['', t.build])[1] + ' ' + link(t.build_url, 'Open') : ''], ['Latest passing', t.latest_passing ? `<code>${esc(t.latest_passing.slice(0, 12))}</code>` : ''], ['Latest release', esc(t.release)], ['GitHub read', ago(s.link.checked_at)]])}` : ''}
      <h3>Details</h3>${facts([['Kind', esc(s.kind)], ['Runs on', s.parent_asset ? `<a href="#service/${esc(s.parent_asset.id)}">${esc(s.parent_asset.name)}</a>` : ''], ['Address', esc(a.address)], ['Ports', a.ports?.length ? esc(a.ports.join(', ')) : ''], ['Image', a.image ? `<code>${esc(a.image)}</code>` : ''], ['Digest', a.digest ? `<code>${esc(a.digest.slice(0, 19))}</code>` : ''], ['Version', esc(a.version)], ['Memory', a.mem_total ? `${size(a.mem_used)} of ${size(a.mem_total)}` : ''], ['Disk', a.disk_total && a.disk_used ? `${size(a.disk_used)} of ${size(a.disk_total)}` : ''], ['Running for', a.uptime ? span(a.uptime) : ''], ['Restarts', a.restarts ? String(a.restarts) : ''], ['Schedule', esc(a.schedule)], ['Last good run', a.last_good ? clock(a.last_good) : ''], ['Seen by', esc(label(s.source)) + ', ' + ago(s.observed_at)], ['Note', esc(a.note)]])}
      ${s.children.length ? `<h3>On it</h3><div class="list">${s.children.slice(0, 200).map(k => `<a class="row slim" href="#service/${esc(k.id)}"><span class="grow">${esc(k.name)}</span>${status(k.status)}</a>`).join('')}</div>` : ''}
      ${s.timeline.length ? `<h3>Recent changes</h3>${timeline(s.timeline)}` : ''}`,
      foot: `${a.managed ? '' : s.can.map(op => `<button class="button ${op === 'delete' ? 'danger' : ''}" type="button" data-act="switch" data-id="${esc(s.id)}" data-op="${op}">${{ restart: 'Restart', stop: 'Turn off', start: 'Turn on', delete: 'Remove' }[op]}</button>`).join('')}${a.managed ? `<button class="button" type="button" data-act="manage" data-target="${esc(s.parent.split(':')[1])}" data-id="${esc(a.project || s.name)}">Manage</button>` : ''}<button class="button" type="button" data-act="window" data-id="${esc(s.id)}">Plan maintenance</button><button class="button" type="button" data-act="ignore" data-id="${esc(s.id)}" data-on="${s.ignored ? '' : '1'}">${s.ignored ? 'Watch again' : 'Ignore'}</button>`
    }
  },
  async plan(id) {
    const p = await api('/api/plan/' + encodeURIComponent(id)), b = p.body, f = b.facts || {}, op = p.action.startsWith('op:'), small = op || ['restart', 'remove', 'rollback'].includes(p.action)
    return {
      title: p.title, keep: p.state === 'proposed', body: `<p class="lead">${p.state === 'blocked' ? tag('down', 'Can’t run') : p.state === 'proposed' ? tag(p.risk === 'elevated' ? 'warn' : 'busy', p.risk === 'elevated' ? 'Higher risk' : 'Ready') : tag(...(JOB[p.state] || ['quiet', p.state]))} <span>on ${esc(b.host)}</span></p>
      ${b.problems.length ? `<div class="callout bad"><h3>What’s in the way</h3><ul>${b.problems.map(x => `<li>${code(x)}</li>`).join('')}</ul></div>` : ''}${b.warnings.length ? `<div class="callout"><ul>${b.warnings.map(x => `<li>${code(x)}</li>`).join('')}</ul></div>` : ''}
      ${facts([['Version', (b.images || []).map(i => `<code>${esc(i.pinned.split('@')[0])}</code><br><small>${esc(i.digest.slice(0, 26))}…</small>`).join('<br>')], ['From', b.source?.repo ? link('https://github.com/' + b.source.repo, b.source.repo) + (b.source.sha ? ` <code>${esc(b.source.sha.slice(0, 7))}</code>` : '') : ''], ['Download', b.download_mb && !small ? b.download_mb + ' MB' : ''], ['May use', f.memory_mb && !small ? `${f.memory_mb} MB memory, ${f.cpus} CPU` : ''], ['Ports', small ? '' : (b.ports || []).map(x => `${x[0]} → ${x[1]}`).join(', ')], ['Containers', op && b.members.length > 1 ? esc(b.members.join(', ')) : ''], ['Storage', op ? '' : esc([...(f.volumes || []), ...(f.binds || [])].join(', ')) || 'None'], ['Parts', (f.services || []).length > 1 ? esc(f.services.join(', ')) : ''], ['Proof it works', b.url && !['remove', 'op:stop', 'op:delete'].includes(p.action) ? `<code>${esc(b.url)}</code> answers three times in a row` : ''], ['Backup', esc(b.backup)], [op ? 'To undo' : 'If it fails', esc(b.undo)]])}
      ${b.diff ? `<details class="fold" data-key="diff" ${p.action === 'install' ? '' : 'open'}><summary>Exact change</summary><pre>${b.diff.split('\n').map(l => `<span class="${l[0] === '+' ? 'add' : l[0] === '-' ? 'del' : ''}">${esc(l)}</span>`).join('\n')}</pre></details>` : ''}
      <p class="note">Plan ${esc(p.id)}, digest ${esc(p.digest.slice(0, 12))}. ${p.approval ? 'This approval works once, for this exact plan, for 10 minutes.' : ''}</p>${p.job ? `<a class="row boxed" href="#job/${p.job.id}"><span class="grow"><strong>See the job</strong></span>${tag(...(JOB[p.job.state] || ['quiet', p.job.state]))}</a>` : ''}`,
      foot: p.approval ? `<button class="button" type="button" data-act="dismiss" data-id="${p.id}">Dismiss</button><button class="button primary" type="button" data-act="approve" data-id="${p.id}" data-digest="${p.digest}" data-token="${esc(p.approval)}">${S.settings.automation ? 'Approve and run' : 'Approve, run after resume'}</button>` : ''
    }
  },
  async job(id) {
    const j = await api('/api/job/' + encodeURIComponent(id)), active = ['queued', 'running', 'held'].includes(j.state), at = j.steps.findIndex(s => s.id === j.step)
    return {
      title: j.title, live: active, body: `<p class="lead">${tag(...(JOB[j.state] || ['quiet', j.state]))} <span>on ${esc(j.host)}, ${active ? 'started ' + ago(j.created_at) : 'took ' + span((j.finished_at || now()) - (j.started_at || j.created_at))}</span></p>
      ${j.error ? `<div class="callout bad"><p>${esc(j.error)}</p></div>` : ''}
      <ol class="steps">${j.steps.map((s, i) => `<li class="${j.state === 'done' || (at >= 0 && i < at) ? 'done' : i === at && active ? 'now' : i === at ? 'fail' : ''}">${esc(s.text)}</li>`).join('')}${j.step === 'undo' ? `<li class="${active ? 'now' : j.state === 'rolled-back' ? 'done' : 'fail'}">Putting things back</li>` : ''}</ol>
      ${j.state === 'done' && j.url && !['remove', 'op:stop', 'op:delete'].includes(j.action) ? `<p><a href="${esc(j.url)}" target="_blank" rel="noopener noreferrer">Open ${esc(j.service.split('/').pop().replace(/^tn:/, ''))}</a></p>` : ''}
      <h3>Timeline</h3>${timeline(j.timeline)}<p class="note">Approved by ${esc(j.approved_by)}.</p>`, foot: j.state === 'done' && j.action !== 'remove' && !j.action.startsWith('op:') ? `<button class="button" type="button" data-act="manage" data-target="${esc(j.target)}" data-id="${esc(j.service)}">Manage</button>` : ''
    }
  }
}
async function drawRoute(kind, id, quiet) {
  const mine = ++drawerSeq
  drawer = { kind, id }
  if (!quiet) { openDrawer({ incident: 'Incident', service: 'Service', plan: 'Plan', job: 'Job' }[kind]); paint($('#drawer-body'), loading); foot('') }
  try {
    const d = await DRAW[kind](id)
    if (mine !== drawerSeq || !drawer) return
    drawer.keep = d.keep; drawer.live = d.live
    openDrawer(d.title); paint($('#drawer-body'), d.body); foot(d.foot)
  } catch (e) { if (mine === drawerSeq && drawer && !quiet) paint($('#drawer-body'), failed(e, 'redraw')) }
}
function sheet(title, body, footer = '') { drawerSeq++; drawer = { kind: 'sheet' }; openDrawer(title); paint($('#drawer-body'), body); foot(footer) }

function deploySheet(pre = {}) {
  const targets = S.agents.filter(a => a.connected)
  if (!targets.length) return sheet('Deploy something', empty('No executor is connected', 'DenOps can only install on a Docker host that runs its executor. It can still watch everything else.'))
  const best = targets.find(a => a.role !== 'sandbox') || targets[0]
  sheet('Deploy something', `<form id="deploy-form"><p class="note">You see the full plan first. Nothing runs until you approve it.</p>
  <label>Repository or image<input name="source" autocapitalize="none" autocorrect="off" spellcheck="false" placeholder="github.com/owner/app or ghcr.io/owner/app:1.2" value="${esc(pre.source || '')}"></label>
  <details class="fold" data-key="compose"><summary>Use a compose file instead</summary><label>Compose file<textarea name="compose" rows="9" spellcheck="false" autocapitalize="none"></textarea></label></details>
  <label>Name<input name="name" autocapitalize="none" autocorrect="off" pattern="[a-z0-9][a-z0-9\\-]{1,38}" required placeholder="my-app"></label>
  <label>Install on<select name="target">${targets.map(a => `<option value="${esc(a.id)}" ${a === best ? 'selected' : ''}>${esc(a.name)}</option>`).join('')}</select></label>
  <details class="fold" data-key="more"><summary>Port, check and values</summary><label>Port inside the container<input name="port" inputmode="numeric" pattern="\\d*"></label><label>Page that proves it works<input name="path" value="/" autocapitalize="none"></label><label>Values it needs, one per line<textarea name="values" rows="4" placeholder="KEY=value" spellcheck="false" autocapitalize="none"></textarea></label></details>
  <p id="deploy-error" class="error" role="alert"></p><button class="button primary wide" type="submit">Make the plan</button></form>`)
  $('#deploy-form [name=source]').addEventListener('input', e => { const n = $('#deploy-form [name=name]'); if (!n.dataset.touched) n.value = e.target.value.split('@')[0].replace(/\/$/, '').split('/').pop().split(':')[0].replace(/\.git$/, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 30) })
  $('#deploy-form [name=name]').addEventListener('input', e => { e.target.dataset.touched = '1' })
}
document.addEventListener('submit', async e => {
  const f = e.target
  if (f.id === 'deploy-form') {
    e.preventDefault()
    const v = Object.fromEntries(new FormData(f)), b = f.querySelector('[type=submit]'), src = v.source.trim(), body = { target: v.target, name: v.name, path: v.path || '/' }
    if (v.compose.trim()) body.compose = v.compose; else if (/github\.com\//.test(src) || /^[\w.-]+\/[\w.-]+$/.test(src)) body.repo = src; else body.image = src
    if (v.port) body.port = v.port
    body.values = Object.fromEntries(v.values.split('\n').map(l => l.match(/^\s*([A-Za-z_]\w*)\s*=\s*(.*)$/)).filter(Boolean).map(m => [m[1], m[2]]))
    b.disabled = true; b.textContent = 'Checking it…'; $('#deploy-error').textContent = ''
    try { const r = await api('/api/plans', 'POST', body); location.hash = '#plan/' + r.plan } catch (x) { $('#deploy-error').textContent = x.message } finally { b.disabled = false; b.textContent = 'Make the plan' }
  }
  if (f.id === 'connect-form') {
    e.preventDefault()
    const b = f.querySelector('[type=submit]'); b.disabled = true
    try { const r = await api('/api/connections', 'POST', { name: f.dataset.id, value: f.value.value.trim() }); closeDrawer(); toast(r.test || (f.value.value ? 'Saved. DenOps uses it on the next pass.' : 'Removed.')); await refresh(); await renderView() } catch (x) { $('#connect-error').textContent = x.message } finally { b.disabled = false }
  }
  if (f.id === 'chat-form') { e.preventDefault(); const t = f.text.value.trim(); if (t) { f.text.value = ''; ask(t) } }
})
async function ask(text) {
  const rows = cache.chat || (cache.chat = [])
  rows.push({ role: 'you', text }); lastActions = []
  paint($('#chat-log'), chatHtml(rows) + '<div class="bubble wait"><i></i><i></i><i></i><span class="sr">Working on it</span></div>'); bottom()
  try { const r = await api('/api/chat', 'POST', { text }); rows.push({ role: 'denops', text: r.text, links: [...r.links, ...r.actions.filter(a => a.href)] }); lastActions = r.actions; refresh().then(() => renderView()).catch(() => { }) } catch (e) { rows.push({ role: 'denops', text: e.message }) }
  if ($('#chat-log')) { paint($('#chat-log'), chatHtml(rows)); bottom() }
}
const bottom = () => { const l = $('#chat-log'); if (l) l.scrollTop = l.scrollHeight }

// ---------------------------------------------------------------- actions
async function doing(el, fn, done) {
  if (el) { if (el.dataset.busy) return; el.dataset.busy = '1'; el.disabled = true }
  try { const r = await fn(); if (done) toast(done); return r === undefined ? true : r } catch (e) { toast(e.message, true); return null } finally { if (el) { delete el.dataset.busy; el.disabled = false } }
}
const ACT = {
  close: closeDrawer, 'confirm-cancel': () => endConfirm(false),
  retry: async el => { await doing(el, async () => { await refresh(); await renderView() }) },
  redraw: () => drawer && drawRoute(drawer.kind, drawer.id),
  status: () => sheet('Status', `<p class="lead">${offline ? 'DenOps can’t be reached.' : S.healthy ? 'DenOps is checking and its rules are running.' : 'DenOps is starting, or its checks have stalled.'}</p>${facts([['Problems', String(urgent().length)], ['Proven working', String(proven())], ['Automation', S.settings.automation ? 'On, within your rules' : 'Stopped'], ['Rack', esc(S.sleep || 'Awake')], ['Outside observer', S.heartbeat ? 'Set' : 'Not set'], ['Telegram', S.telegram.owner ? 'Paired' : 'Not paired'], ['AI help', S.ai ? 'Available' : 'Off. Rules still work'], ['Updated', ago(S.now)]])}`, `<a class="button" href="#settings">Settings</a><button class="button ${S.settings.automation ? 'danger' : 'primary'}" type="button" data-act="automation">${S.settings.automation ? 'Stop automation' : 'Resume automation'}</button>`),
  automation: async el => {
    const on = !S.settings.automation
    const r = await doing(el, () => api('/api/automation', 'POST', { on }))
    if (!r) return
    const missed = Object.entries(r.hosts).filter(x => !x[1]).map(x => agentName(x[0]))
    toast(on ? 'Automation is running again.' : missed.length ? `Stopped. ${missed.join(', ')} couldn’t be told directly, but nothing will be sent there.` : 'Stopped. Nothing will change until you resume.')
    await refresh(); await renderView(); if (drawer?.kind === 'sheet') ACT.status()
  },
  filter: el => { filter = el.dataset.id; paint($('#service-list'), services(cache.services)) },
  'clear-filter': () => { filter = 'all'; query = ''; $('#service-search').value = ''; paint($('#service-list'), services(cache.services)) },
  part: el => { part = el.dataset.id; renderView() }, feed: el => { feed = el.dataset.id; cache.activity = null; renderView() },
  older: async el => { const d = cache.activity, r = await doing(el, () => api(`/api/activity?view=${feed}&before=${d.rows.at(-1).id}`)); if (r) { d.rows.push(...r.rows); cache.older = true; paint($('#main'), activity(d)); if (!r.rows.length) toast('That’s the beginning.') } },
  'new-deploy': () => deploySheet(),
  template: async el => { const target = (S.agents.find(a => a.connected && a.role !== 'sandbox') || S.agents.find(a => a.connected))?.id; if (!target) return deploySheet(); const r = await doing(el, () => api('/api/plans', 'POST', { template: el.dataset.id, name: el.dataset.id, target })); if (r) location.hash = '#plan/' + r.plan },
  manage: el => sheet(el.dataset.id, `<p>DenOps installed this on ${esc(agentName(el.dataset.target))}, so it can change it. Each action shows its plan first.</p><div class="stack">${[['restart', 'Restart'], ['rollback', 'Go back to the previous version'], ['remove', 'Remove it, keep its data']].map(([a, t]) => `<button class="button ${a === 'remove' ? 'danger' : ''}" type="button" data-act="simple" data-do="${a}" data-target="${esc(el.dataset.target)}" data-id="${esc(el.dataset.id)}">${t}</button>`).join('')}</div>`),
  simple: async el => { const r = await doing(el, () => api('/api/plans', 'POST', { action: el.dataset.do, target: el.dataset.target, service: el.dataset.id })); if (r) location.hash = '#plan/' + r.plan },
  fix: async el => { const r = await doing(el, () => api(`/api/incident/${el.dataset.id}/fix`, 'POST', {})); if (r) location.hash = '#plan/' + r.plan },
  switch: async el => { const r = await doing(el, () => api('/api/switch', 'POST', { id: el.dataset.id, op: el.dataset.op })); if (r) location.hash = '#plan/' + r.plan },
  answer: async el => {
    const r = await doing(el, () => api('/api/question/' + el.dataset.id, 'POST', { answer: el.dataset.option })); if (!r) return
    toast(r.text); lastActions = []; await refresh(); await renderView()
    const to = r.job ? '#job/' + r.job : (r.actions || []).find(a => a.href)?.href
    if (to) location.hash = to
  },
  'end-project': async el => { if (await doing(el, () => api('/api/project/' + el.dataset.id, 'DELETE'), 'Ended. Nothing else changes.')) { await refresh(); renderView() } },
  approve: async el => { const r = await doing(el, () => api(`/api/plan/${el.dataset.id}/approve`, 'POST', { digest: el.dataset.digest, token: el.dataset.token })); if (r) location.hash = '#job/' + r.job; else if (!offline) drawRoute('plan', el.dataset.id) },
  dismiss: async el => { if (await doing(el, () => api(`/api/plan/${el.dataset.id}/dismiss`, 'POST', {}), 'Dismissed.')) { closeDrawer(); await refresh(); renderView() } },
  snooze: async el => { const h = +el.dataset.hours; if (await doing(el, () => api(`/api/incident/${el.dataset.id}/snooze`, 'POST', { hours: h }), h ? `Snoozed for ${span(h * 3600)}.` : 'Snooze ended.')) { closeDrawer(); await refresh(); renderView() } },
  ignore: async el => { if (await doing(el, () => api('/api/service/ignore', 'POST', { id: el.dataset.id, ignored: !!el.dataset.on }), el.dataset.on ? 'Ignored. Find it again under Services.' : 'Watching it again.')) { closeDrawer(); await refresh(); cache.services = null; renderView() } },
  window: el => sheet('Plan maintenance', `<p>No alerts for ${el.dataset.id === 'all' ? 'anything' : 'this and everything on it'} until the time is up. DenOps keeps recording.</p><div class="stack">${[1, 2, 4, 8, 24].map(h => `<button class="button" type="button" data-act="window-start" data-id="${esc(el.dataset.id)}" data-hours="${h}">${span(h * 3600)}</button>`).join('')}</div>`),
  'window-start': async el => { if (await doing(el, () => api('/api/windows', 'POST', { scope: el.dataset.id, hours: +el.dataset.hours }), 'Maintenance started.')) { closeDrawer(); await refresh(); renderView() } },
  'end-window': async el => { if (await doing(el, () => api('/api/windows/' + el.dataset.id, 'DELETE'), 'Maintenance ended.')) { await refresh(); renderView() } },
  ask: el => ask(el.dataset.id),
  connect: el => { const c = cache.settings.conn.find(x => x.name === el.dataset.id), h = HELP[c.name]; sheet(c.label, `<form id="connect-form" data-id="${c.name}"><p>${esc(h?.how || '')}</p><label>Value<input name="value" type="password" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" ${c.set ? '' : 'required'}></label><p class="note">${c.set ? 'Leave it empty to remove the saved value.' : 'It’s encrypted and can’t be read back.'}</p><p id="connect-error" class="error" role="alert"></p><button class="button primary wide" type="submit">Save</button></form>`); $('#connect-form [name=value]').focus() },
  'tg-pair': async el => { const r = await doing(el, () => api('/api/telegram/pair', 'POST', {})); if (r) { await refresh(); await renderView(); paint($('#tg-code'), `<div class="callout"><p>Within 10 minutes, send this to your bot in a private chat:</p><p class="code">/pair ${esc(r.code)}</p><p>Then come back here to confirm your ID.</p></div>`) } },
  'tg-confirm': async el => { if (await doing(el, () => api('/api/telegram/confirm', 'POST', { user: +el.dataset.id }), 'Paired.')) { await refresh(); renderView() } },
  'tg-unpair': async el => { if (await doing(el, () => api('/api/telegram', 'DELETE'), 'Unpaired. The bot now ignores everyone.')) { await refresh(); renderView() } },
  'test-alert': async el => { const r = await doing(el, () => api('/api/alerts/test', 'POST', {})); if (r) toast(`Sent to ${plural(r.channels, 'channel')}.`) },
  revoke: async el => { if (await doing(el, () => api('/api/devices/' + el.dataset.id, 'DELETE'), 'Removed. It can’t sign in any more.')) renderView() },
  'pair-phone': async el => { const r = await doing(el, () => api('/api/devices/code', 'POST', {})); if (r) sheet('Add the phone app', `<p>Install the app from ${link('https://github.com/palermostest25/DenOps/releases/latest', 'the latest release')}, open it and scan this. It works once, for 10 minutes.</p><div class="qr">${r.qr}</div><p>On the phone right now? <a href="${esc(r.link)}">Open it in the app</a>.</p><p class="note">Server ${esc(r.url)}</p>`) },
  theme: el => { theme(el.dataset.id); painted.main = null; renderView(); api('/api/settings', 'PATCH', { theme: el.dataset.id }).catch(() => { }) },
  logout: async el => { if (await doing(el, () => api('/api/logout', 'POST', {}))) signedOut() }
}
document.addEventListener('click', e => { const el = e.target.closest('[data-act]'); if (el && !['INPUT', 'SELECT'].includes(el.tagName) && ACT[el.dataset.act]) { e.preventDefault(); ACT[el.dataset.act](el) } })
document.addEventListener('change', async e => {
  const el = e.target, a = el.dataset?.act, back = () => { el.checked = !el.checked }
  if (a === 'rule' && !await doing(el, () => api('/api/settings', 'PATCH', { policy: { target: el.dataset.target, rules: { [el.dataset.id]: el.checked } } }), el.checked ? 'Rule is on.' : 'Rule is off.')) back()
  if (a === 'catalog') { const on = new Set(S.settings.catalog_approved); el.checked ? on.add(el.dataset.id) : on.delete(el.dataset.id); if (!await doing(el, () => api('/api/settings', 'PATCH', { catalog_approved: [...on] }), 'Saved.')) back() }
  if (a === 'digest' && !await doing(el, () => api('/api/settings', 'PATCH', { digest: el.checked }), 'Saved.')) back()
  if (a === 'digest-hour') await doing(el, () => api('/api/settings', 'PATCH', { digest_hour: +el.value }), 'Saved.')
  if (a === 'push' && !await doing(el, () => togglePush(el.checked))) back()
  if (['rule', 'catalog', 'digest'].includes(a)) { await refresh(); renderView() }
})
document.addEventListener('input', e => { if (e.target.id === 'service-search') { query = e.target.value; paint($('#service-list'), services(cache.services || [])) } })
async function togglePush(on) {
  const reg = await navigator.serviceWorker.ready
  if (!on) { const s = await reg.pushManager.getSubscription(); await api('/api/push', 'POST', {}); await s?.unsubscribe(); return toast('Notifications are off here.') || true }
  if (await Notification.requestPermission() !== 'granted') throw new Problem('Notifications are blocked. Allow them for DenOps in your device settings.')
  const key = (await api('/api/push/key')).key, raw = Uint8Array.from(atob(key.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0))
  const sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: raw })
  await api('/api/push', 'POST', { subscription: sub.toJSON() })
  toast('On. A test notification is on its way.')
  return true
}

// ---------------------------------------------------------------- views and routing
const VIEWS = ['overview', 'services', 'deploys', 'agent', 'activity', 'settings']
let viewSeq = 0
async function renderView(fresh) {
  if (!S) return
  const mine = ++viewSeq, main = $('#main'), still = () => mine === viewSeq && S
  nav(); pill(); banner()
  main.dataset.view = view
  try {
    if (view === 'overview') paint(main, overview())
    if (view === 'services') {
      if (fresh || !$('#service-list')) paint(main, `<div class="page-head"><h1>Services</h1></div><input id="service-search" type="search" placeholder="Find a service" aria-label="Find a service" value="${esc(query)}"><div class="filters" id="service-filters"></div><div id="service-list">${cache.services ? '' : loading}</div>`)
      if (cache.services) paint($('#service-list'), services(cache.services))
      const rows = await api('/api/services'); if (!still()) return
      cache.services = rows; paint($('#service-list'), services(rows))
    }
    if (view === 'deploys') {
      if (!cache.deploys && fresh) paint(main, `<div class="page-head"><h1>Deploys</h1></div>${loading}`)
      const [d, r] = await Promise.all([api('/api/deploys'), part === 'repos' ? api('/api/repos') : cache.repos || []]); if (!still()) return
      cache.deploys = d; cache.repos = r; paint(main, deploys(d, r))
    }
    if (view === 'agent') {
      if (fresh || !$('#chat-log')) {
        paint(main, `<div class="agent"><section class="talk"><div class="page-head"><h1>Agent</h1></div><div id="chat-log" class="chat" aria-live="polite">${loading}</div><div class="asks">${ASK.map(q => `<button class="chip" type="button" data-act="ask" data-id="${esc(q)}">${esc(q)}</button>`).join('')}</div><form id="chat-form"><input name="text" aria-label="Ask DenOps" placeholder="Ask, or say what to do" autocomplete="off" enterkeyhint="send" maxlength="1500"><button class="button primary" type="submit">Send</button></form></section><div class="rules" id="rules"></div></div>`)
        const rows = await api('/api/chat'); if (!still()) return
        cache.chat = rows; paint($('#chat-log'), chatHtml(rows)); bottom()
      }
      const html = rules(), changed = painted.rules !== html
      paint($('#rules'), html)
      if (changed || !cache.catalog) {
        cache.catalog ||= (await api('/api/deploys')).catalog; if (!still()) return
        $('#approvals').innerHTML = cache.catalog.filter(t => t.id !== 'canary').map(t => `<label class="switch"><span><strong>${esc(t.name)}</strong><small>${esc(t.why)}</small></span><input type="checkbox" data-act="catalog" data-id="${esc(t.id)}" ${S.settings.catalog_approved.includes(t.id) ? 'checked' : ''}><i></i></label>`).join('')
      }
    }
    if (view === 'activity') {
      if (cache.older && !fresh && cache.activity) return
      if (!cache.activity) paint(main, `<div class="page-head"><h1>Activity</h1></div>${loading}`)
      const d = await api('/api/activity?view=' + feed); if (!still()) return
      cache.activity = d; cache.older = false; paint(main, activity(d))
    }
    if (view === 'settings') {
      if (!cache.settings) paint(main, `<div class="page-head"><h1>Settings</h1></div>${loading}`)
      const [conn, devices] = await Promise.all([api('/api/connections'), api('/api/devices')]); if (!still()) return
      const code = $('#tg-code')?.innerHTML
      cache.settings = { conn, devices }; paint(main, settings(conn, devices))
      if (code && $('#tg-code') && !S.telegram.pending?.user && !S.telegram.owner) $('#tg-code').innerHTML = code
    }
  } catch (e) { if (still() && !main.querySelector('.row, .bubble')) { paint(main, `<div class="page-head"><h1>${view[0].toUpperCase() + view.slice(1)}</h1></div>${failed(e, 'retry')}`) } }
}
async function route() {
  if (!S) return
  const [head, ...rest] = decodeURIComponent(location.hash.slice(1) || 'overview').split('/'), id = rest.join('/')
  if (DRAW[head] && id) { if (!$('#main').innerHTML) await renderView(true); return drawRoute(head, id) }
  const next = VIEWS.includes(head) ? head : 'overview', moved = next !== view || !$('#main').innerHTML
  if ($('#drawer').open) { drawer = null; $('#drawer').close() }
  view = next
  if (view === 'services' && id) filter = { stale: 'blind', unknown: 'blind', down: 'problem', warn: 'problem', affected: 'problem' }[id] || id
  if (moved) { painted.main = null; $('#main').innerHTML = ''; cache.activity = null; cache.older = false }
  await renderView(moved || (view === 'services' && !!id))
  if (moved) { scrollTo(0, 0); if (document.activeElement?.closest?.('nav')) $('#main').focus({ preventScroll: true }) }
  if (view === 'settings' && id) $('#set-' + CSS.escape(id))?.scrollIntoView({ block: 'start' })
}
addEventListener('hashchange', route)
async function refresh() {
  const first = !S
  S = await api('/api/state')
  skew = S.now - Date.now() / 1000
  if (first) { show('app'); if (S.settings.theme !== store.get('theme') && !store.get('theme')) theme(S.settings.theme); painted = {}; await route() }
}
let ticks = 0
async function loop() {
  if (!document.hidden && S) {
    ticks++
    try {
      if (drawer?.live && !$('#confirm').open) await drawRoute(drawer.kind, drawer.id, true)
      if (ticks % 4 === 0 || S.jobs.length && ticks % 2 === 0) {
        await refresh()
        nav(); pill(); banner()
        if (!document.activeElement?.closest?.('#main select, #main textarea')) await renderView()
        if (drawer && DRAW[drawer.kind] && !drawer.keep && !drawer.live && ticks % 12 === 0) await drawRoute(drawer.kind, drawer.id, true)
      }
    } catch { /* the banner already says so */ }
  }
  setTimeout(loop, 2500)
}
document.addEventListener('visibilitychange', () => { if (!document.hidden && S) refresh().then(() => renderView()).catch(() => { }) })
async function start() {
  try { await refresh() } catch (e) { if (e.code !== 401) { show('boot'); paint($('#boot'), `<span class="mark" aria-hidden="true"></span>${`<div class="empty"><h3>DenOps can’t be reached</h3><p>${e.code === 0 ? 'Check that this device is on the home network.' : esc(e.message)}</p><button class="button primary" type="button" id="boot-retry">Try again</button></div>`}`); $('#boot-retry').onclick = () => { painted.boot = ''; paint($('#boot'), '<span class="mark"></span><p>Opening DenOps…</p>'); start() } } }
}
if ('serviceWorker' in navigator && !native) navigator.serviceWorker.register('/sw.js').catch(() => { })
start(); loop()
