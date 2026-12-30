// Uses the demo lab like a person would, on a phone and a desktop: python -m tests.demo & node tests/browser.cjs
const { chromium } = require('playwright')
const fs = require('fs')
const assert = require('assert')
const base = process.env.DEMO || 'http://localhost:18443', out = 'screenshots/'
fs.mkdirSync(out, { recursive: true })

async function open(browser, width, height, theme) {
  const c = await browser.newContext({ viewport: { width, height }, isMobile: width < 700, hasTouch: width < 700 })
  await c.addInitScript(t => localStorage.setItem('theme', t), theme)
  const p = await c.newPage()
  p.on('pageerror', e => { throw e })
  p.on('console', m => { if (/Content Security Policy/.test(m.text())) throw new Error(m.text()) })
  await p.goto(base)
  await p.fill('#password', 'demo-password')
  await p.click('#signin-form button')
  await p.waitForSelector('.page-head')
  return { c, p, open: () => p.evaluate(() => document.querySelector('#drawer').open) }
}

(async () => {
  const b = await chromium.launch(process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM, args: ['--no-sandbox'] } : {})
  for (const [name, w, h, theme] of [['narrow', 320, 640, 'paper'], ['phone', 390, 844, 'studio'], ['desktop', 1440, 900, 'studio'], ['desktop-paper', 1100, 800, 'paper']]) {
    const { c, p } = await open(b, w, h, theme)
    for (const v of ['overview', 'services', 'deploys', 'agent', 'activity', 'settings']) {
      await p.evaluate(v => { location.hash = v }, v)
      await p.waitForFunction(() => !document.querySelector('#main .loading') && document.querySelector('#main h1'))
      const bad = await p.evaluate(() => {
        const out = []
        if (document.documentElement.scrollWidth > innerWidth) out.push('the page scrolls sideways')
        for (const e of document.querySelectorAll('button,a,input:not([type=checkbox]),select,summary')) { const r = e.getBoundingClientRect(); if (r.width && r.height < 40 && !e.closest('p,dd,small,li,strong') && !e.matches('.skip')) out.push('too small to tap: ' + (e.textContent || e.name).slice(0, 30)) }
        for (const e of document.querySelectorAll('button,a,input,select')) if (e.getBoundingClientRect().width && !(e.textContent.trim() || e.getAttribute('aria-label') || e.labels?.length)) out.push('no name: ' + e.outerHTML.slice(0, 80))
        return out
      })
      assert.deepEqual(bad, [], `${name} ${v}`)
      await p.screenshot({ path: `${out}${name}-${v}.png` })
    }
    const id = await p.evaluate(async () => (await (await fetch('/api/state')).json()).incidents[0].id)
    await p.evaluate(id => { location.hash = 'incident/' + id }, id)
    await p.waitForSelector('.evidence')
    await p.screenshot({ path: `${out}${name}-incident.png` })
    await c.close()
  }

  const { c, p, open: drawer } = await open(b, 390, 844, 'studio')
  // An install, from a typed image to a finished job
  await p.click('.topbar [data-act=new-deploy]')
  await p.fill('[name=source]', 'ghcr.io/example/hello:v1')
  assert.equal(await p.inputValue('#deploy-form [name=name]'), 'hello')
  await p.click('#deploy-form [type=submit]')
  await p.waitForSelector('[data-act=approve]')
  await p.screenshot({ path: out + 'flow-plan.png' })
  await p.click('[data-act=approve]')
  await p.waitForSelector('.steps .now')
  await p.screenshot({ path: out + 'flow-job.png' })
  await p.waitForFunction(() => /Done/.test(document.querySelector('#drawer-body .lead')?.innerText), null, { timeout: 60000 })
  await p.click('#drawer [data-act=close]')
  // A daily question, answered with one tap; and switching something DenOps did not install
  await p.click('#tab-nav a[href="#overview"]')
  await p.waitForSelector('.question')
  await p.screenshot({ path: out + 'flow-question.png' })
  await p.click('.question [data-option=keep]')
  await p.waitForFunction(() => !document.querySelector('.question'))
  await p.evaluate(() => { location.hash = 'service/ct:box/recipes' })
  await p.click('[data-act=switch][data-op=stop]')
  await p.waitForSelector('[data-act=approve]')
  assert(/Turn off recipes/.test(await p.innerText('#drawer-title')))
  await p.screenshot({ path: out + 'flow-switch.png' })
  await p.click('#drawer [data-act=close]')
  // Questions, the global stop, and confirming it is you
  await p.click('#tab-nav a[href="#agent"]')
  await p.fill('#chat-form input', 'Is dashboard running my latest passing build?')
  await p.click('#chat-form button')
  await p.waitForFunction(() => /4 commits behind/.test(document.querySelector('#chat-log').innerText))
  await p.click('section.stop [data-act=automation]')
  await p.waitForSelector('section.stop.off')
  await p.click('#banner [data-act=automation]')
  await p.waitForSelector('section.stop:not(.off)')
  // A snooze from the incident itself, then taken back
  await p.evaluate(async () => { const s = await (await fetch('/api/state')).json(); location.hash = 'incident/' + s.incidents[0].id })
  await p.click('.snooze [data-hours="1"]')
  await p.waitForFunction(() => !document.querySelector('#drawer').open)
  // The keyboard closes what it opened
  await p.click('.topbar .status-pill')
  assert(await drawer())
  await p.keyboard.press('Escape')
  assert(!await drawer())
  // Offline is said out loud, and the app still opens
  await c.setOffline(true)
  await p.waitForSelector('body.offline', { timeout: 20000 })
  await p.reload()
  await p.waitForSelector('#boot-retry')
  await c.setOffline(false)
  await p.click('#boot-retry')
  await p.waitForSelector('.page-head')
  await b.close()
  console.log('Browser checks passed.')
})().catch(e => { console.error(e); process.exit(1) })
