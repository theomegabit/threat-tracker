import { test, expect } from '@playwright/test'
import type { Page } from '@playwright/test'
import { execFileSync } from 'node:child_process'
import https from 'node:https'

let password = 'Aster!dawn-forest-7359'
const token = process.env.TT_SETUP_TOKEN || ''
function sql(query: string): string {
  return execFileSync('docker', ['exec', '-i', '--user', 'postgres', process.env.TT_AUTH_POSTGRES!, 'psql', '-X', '-q', '-w', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'threattracker', '-c', query], { encoding: 'utf8' }).trim()
}

// A restarted web is locked until its secrets are delivered again, so a restart
// is followed by an unlock; the environment carries the compose project.
function restartWeb() {
  execFileSync('docker', ['compose', '-p', process.env.TT_AUTH_PROJECT!, '-f', 'compose.yaml', '-f', process.env.TT_AUTH_COMPOSE_OVERRIDE!, 'restart', 'web'], { cwd: '..', stdio: 'pipe' })
  execFileSync('./scripts/unlock.sh', { cwd: '..', stdio: 'pipe' })
}
async function call(page: Page, path: string, method = 'GET', body?: unknown, csrf?: string) {
  return page.evaluate(async ({ path, method, body, csrf }) => {
    const response = await fetch(`/api/${path}`, { method, credentials: 'same-origin', headers: { 'Content-Type': 'application/json', ...(csrf === undefined ? {} : { 'X-TT-CSRF': csrf }) }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) })
    return { status: response.status, retry: response.headers.get('Retry-After'), body: await response.json() }
  }, { path, method, body, csrf })
}
async function csrf(page: Page): Promise<string> { return (await call(page, 'session')).body.csrf }
let attackerAddress = 200
function attackFromOtherIP(kind: 'correct-password' | 'wrong-password' | 'resolved') {
  const image = 'mcr.microsoft.com/playwright:v1.66.0-noble@sha256:34fd38488e4367bb217f88795119f8f07eb2822ee8684d7f24d3430945319bbe'
  const credential = Buffer.from(sql("SELECT encode(credential_id,'hex') FROM tt.webauthn_credentials LIMIT 1"), 'hex').toString('base64url')
  const handle = Buffer.from(sql("SELECT id FROM tt.users WHERE username='admin'")).toString('base64url')
  // This container has its own RemoteAddr. Wait out each advertised IP lock
  // before the next failure so >max_attempts assertions actually get validated.
  const code = `const https=require('node:https'), crypto=require('node:crypto');
    const kind=${JSON.stringify(kind)}, password=${JSON.stringify(password)}, credential=${JSON.stringify(credential)}, handle=${JSON.stringify(handle)}, origin=${JSON.stringify(process.env.TT_AUTH_URL)};
    function req(path,body,cookie,csrf){return new Promise((resolve,reject)=>{const r=https.request('https://web:8443/api/'+path,{rejectUnauthorized:false,method:body?'POST':'GET',headers:{'Content-Type':'application/json',...(cookie?{Cookie:cookie,'X-TT-CSRF':csrf}:{})}},res=>{let data='';res.on('data',b=>data+=b);res.on('end',()=>resolve({status:res.statusCode,body:JSON.parse(data),cookie:res.headers['set-cookie'],retry:res.headers['retry-after']}));});r.on('error',reject);r.end(body?JSON.stringify(body):undefined);});}
    (async()=>{const pre=await req('session'), cookie=pre.cookie[0].split(';')[0], csrf=pre.body.csrf, statuses=[];
      for(let i=0;i<4;i++) {
        if(kind==='correct-password') { statuses.push((await req('signin',{username:'admin',password},cookie,csrf)).status); }
        else if(kind==='wrong-password') {
          let result=await req('signin',{username:'admin',password:'incorrect-password'},cookie,csrf);
          while(result.status===429){await new Promise(r=>setTimeout(r,Number(result.retry)*1000+100));result=await req('signin',{username:'admin',password:'incorrect-password'},cookie,csrf);}
          statuses.push(result.status);
        }
        else {
          let start=await req('signin/passkey',{},cookie,csrf);
          while(start.status===429){await new Promise(r=>setTimeout(r,Number(start.retry)*1000+100));start=await req('signin/passkey',{},cookie,csrf);}
          const auth=Buffer.alloc(37);crypto.createHash('sha256').update('localhost').digest().copy(auth);auth[32]=5;
          const assertion={id:credential,rawId:credential,type:'public-key',response:{userHandle:handle,authenticatorData:auth.toString('base64url'),clientDataJSON:Buffer.from(JSON.stringify({type:'webauthn.get',challenge:start.body.publicKey.challenge,origin})).toString('base64url'),signature:Buffer.from('3006020101020101','hex').toString('base64url')}};
          statuses.push((await req('signin/finish',assertion,cookie,csrf)).status);
        }
        if(kind==='correct-password')break;
      }
      const next=await req('signin/passkey',{},cookie,csrf);console.log(JSON.stringify({statuses,next:next.status,retry:next.retry}));
    })().catch(()=>process.exit(1));`
  const gateway = execFileSync('docker', ['network', 'inspect', '-f', '{{(index .IPAM.Config 0).Gateway}}', process.env.TT_AUTH_NETWORK!], { encoding: 'utf8' }).trim()
  const ip = gateway.replace(/\d+$/, String(attackerAddress++))
  return JSON.parse(execFileSync('docker', ['run', '--rm', '-i', '--network', process.env.TT_AUTH_NETWORK!, '--ip', ip, '--entrypoint', 'node', image], { input: code, encoding: 'utf8' }))
}
// Success deliberately retains IP history; wait for the advertised backoff
// instead of assuming successful account authentication resets the IP counter.
async function waitUnlocked(page: Page) {
  for (let i = 0; i < 3; i++) {
    const result = await call(page, 'signin/passkey', 'POST', {}, await csrf(page))
    if (result.status !== 429) { expect(result.status).toBe(200); return }
    await new Promise(resolve => setTimeout(resolve, Number(result.retry) * 1000 + 100))
  }
  throw new Error('IP lock did not expire')
}
// The signed-in shell opens on the dashboard; the account forms are on the Account page.
async function openAccount(page: Page) {
  await page.getByRole('button', { name: /Account menu/ }).click()
  await page.getByRole('menuitem', { name: 'Account settings' }).click()
  await expect(page.getByRole('heading', { name: 'Account', exact: true })).toBeVisible()
}
async function signedIn(page: Page) {
  await expect(page.getByRole('navigation', { name: 'Main views' })).toBeVisible()
  await openAccount(page)
}
let csrfProofFailed = false
async function proof(label: string, fn: () => Promise<void>, continueCSRF = false) {
  try { await fn(); console.log(`PASS ${label}`) }
  catch { console.log(`FAIL ${label}`); if (continueCSRF) { csrfProofFailed = true; return }; throw new Error(`Proof failed: ${label}`) }
}

test('real database and browser auth contract', async ({ page, context }) => {
  const cdp = await context.newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  const authenticatorOptions = { protocol: 'ctap2' as const, transport: 'internal' as const, hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true }
  let { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: authenticatorOptions })
  try {
    await page.goto('/')
    await expect(page.getByRole('heading', { name: 'Set up ThreatTracker' })).toBeVisible()
    await proof('setup without or with wrong token refused; abandoned account unchanged (a)', async () => {
      const c = await csrf(page)
      for (const t of ['', 'wrong-token']) expect((await call(page, 'setup', 'POST', { token: t, username: 'admin', password }, c)).status).toBe(403)
      expect(sql("SELECT count(*) FROM tt.users WHERE username='abandoned'")).toBe('1')
    })
    await proof('pre-session CSRF missing or wrong refused (i)', async () => {
      for (const c of [undefined, 'wrong-csrf']) expect((await call(page, 'setup', 'POST', { token, username: 'admin', password: 'short' }, c)).status).toBe(403)
    }, true)
    await proof('signin without CSRF header refused (i)', async () => {
      expect((await call(page, 'signin', 'POST', { username: 'admin', password })).status).toBe(403)
    }, true)
    if (csrfProofFailed) throw new Error('CSRF proofs failed')
    await proof('setup rejects breached (case-insensitive) and short passwords (g)', async () => {
      const c = await csrf(page)
      for (const p of ['PasswordPassword', 'too-short']) expect((await call(page, 'setup', 'POST', { token, username: 'admin', password: p }, c)).status).toBe(400)
      expect(sql("SELECT count(*) FROM tt.users WHERE username='abandoned'")).toBe('1')
    })
    await page.getByLabel('Setup token', { exact: true }).fill(token)
    await page.getByLabel('Username', { exact: true }).fill('  ADMIN  ')
    await page.getByLabel('Password', { exact: true }).fill(password)
    await page.getByRole('button', { name: 'Create admin' }).click()
    await expect(page.getByRole('heading', { name: 'Register your first passkey' })).toBeVisible()
    await proof('enrolment session cannot access home, account or sensitive APIs', async () => {
      expect((await call(page, 'home')).status).toBe(403)
      expect((await call(page, 'passkeys')).status).toBe(403)
      expect((await call(page, 'mode', 'PUT', { mode: 'passkey-only' }, await csrf(page))).status).toBe(403)
      expect(sql("SELECT count(*) FROM tt.audit_log WHERE action='auth.setup'")).toBe('0')
    })
    await proof('new setup token replaces abandoned user; setup reset and started audited', async () => {
      expect(sql("SELECT count(*) FROM tt.users WHERE username='abandoned'")).toBe('0')
      expect(sql("SELECT username FROM tt.users")).toBe('admin')
      expect(sql("SELECT count(*) FROM tt.audit_log WHERE action='auth.setup.reset'")).toBe('1')
      expect(sql("SELECT count(*) FROM tt.audit_log WHERE action='auth.setup.started'")).toBe('2')
    })
    await proof('password enrolment signin is limited and audited with stage', async () => {
      expect((await call(page, 'signout', 'POST', {}, await csrf(page))).status).toBe(200)
      restartWeb()
      await expect.poll(async () => { try { return (await call(page, 'session')).body.setup } catch { return false } }, { timeout: 15_000 }).toBe(true)
      const result = await call(page, 'signin', 'POST', { username: ' ADMIN ', password }, await csrf(page))
      expect(result.status).toBe(200); expect(result.body.enrolment).toBe(true)
      expect(sql("SELECT count(*) FROM tt.audit_log WHERE action='auth.signin.success' AND detail_json->>'stage'='enrolment'")).toBe('1')
      await page.reload()
      await expect(page.getByRole('heading', { name: 'Register your first passkey' })).toBeVisible()
    })
    await page.getByLabel('Passkey name', { exact: true }).fill('First passkey')
    await page.getByRole('button', { name: 'Register passkey', exact: true }).click()
    await proof('setup registers password and virtual passkey, rotates session, signs in and audits (b)', async () => {
      // The first-run secrets step (design §4.7) shows once, after the first passkey.
      await expect(page.getByRole('heading', { name: 'Where your secrets live' })).toBeVisible()
      await page.getByRole('button', { name: 'Continue', exact: true }).click()
      await signedIn(page)
      expect((await call(page, 'home')).status).toBe(200)
      expect(sql("SELECT count(*) FROM tt.audit_log WHERE action='auth.setup'")).toBe('1')
      expect((await call(page, 'session')).body.setup).toBe(false)
      expect(sql('SELECT count(*) FROM tt.sessions')).toBe('1')
      expect(sql("SELECT password_hash LIKE '$argon2id$v=19$m=65536,t=3,p=4$%' FROM tt.users")).toBe('t')
    })
    await proof('session cookie exact security attributes (j)', async () => {
      const cookies = (await context.cookies()).filter(c => c.name === '__Host-tt_session')
      expect(cookies.length).toBe(1)
      const cookie = cookies[0]
      expect(cookie.secure && cookie.httpOnly && cookie.sameSite === 'Strict' && cookie.path === '/' && !cookie.domain.startsWith('.')).toBe(true)
      // CDP host-only domain plus Set-Cookie absence of Domain are checked below.
      const sessionResponse = await page.request.get('/api/session')
      expect(sessionResponse.status()).toBe(200)
    })
    await proof('setup endpoints return 404 after setup; token cannot be reused (c)', async () => {
      expect((await call(page, 'setup', 'POST', { token, username: 'other', password }, await csrf(page))).status).toBe(404)
      expect(sql('SELECT count(*) FROM tt.users')).toBe('1')
    })
    await proof('session CSRF missing or wrong refused (i)', async () => {
      for (const c of [undefined, 'wrong-csrf']) expect((await call(page, 'password', 'PUT', { password }, c)).status).toBe(403)
    })
    await proof('strict JSON rejects unknown fields, trailing JSON and oversized bodies', async () => {
      const c = await csrf(page)
      expect((await call(page, 'password', 'PUT', { password, extra: true }, c)).status).toBe(400)
      expect((await call(page, 'password', 'PUT', { password: 'x'.repeat(66000) }, c)).status).toBe(400)
      expect(await page.evaluate(async c => (await fetch('/api/password', { method: 'PUT', headers: { 'Content-Type': 'application/json', 'X-TT-CSRF': c }, body: '{}{}' })).status, c)).toBe(400)
    })
    await proof('password change rejects breached and short passwords (g)', async () => {
      for (const p of ['passwordpassword', 'short']) expect((await call(page, 'password', 'PUT', { password: p }, await csrf(page))).status).toBe(400)
    })
    await proof('signout clears session cookie, deletes row and API returns 401 (d)', async () => {
      await page.getByRole('button', { name: 'Sign out', exact: true }).click()
      await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible()
      expect((await context.cookies()).some(c => c.name === '__Host-tt_session')).toBe(false)
      expect((await call(page, 'home')).status).toBe(401)
      expect(sql('SELECT count(*) FROM tt.sessions')).toBe('0')
    })
    await proof('stored Argon2 m=131073 and m=4194304 fail under 1 second with generic 401 and bounded memory', async () => {
      const saved = sql('SELECT password_hash FROM tt.users')
      const web = execFileSync('docker', ['compose', '-p', process.env.TT_AUTH_PROJECT!, '-f', 'compose.yaml', '-f', process.env.TT_AUTH_COMPOSE_OVERRIDE!, 'ps', '-q', 'web'], { cwd: '..', encoding: 'utf8' }).trim()
      const memory = () => Number(execFileSync('docker', ['stats', '--no-stream', '--format', '{{json .}}', web], { encoding: 'utf8' }).match(/"MemUsage":"([0-9.]+)MiB/)?.[1])
      const before = memory()
      try {
        for (const m of [131073, 4194304]) {
        sql(`UPDATE tt.users SET password_hash='${saved.replace('m=65536', `m=${m}`)}'`)
        const c = await csrf(page), start = Date.now()
        const result = await call(page, 'signin', 'POST', { username: 'admin', password }, c)
        expect(Date.now() - start).toBeLessThan(1000)
        expect(result.status).toBe(401); expect(result.body).toEqual({ error: 'authentication failed' })
        expect(memory() - before).toBeLessThan(32)
        expect(execFileSync('docker', ['inspect', '-f', '{{.State.OOMKilled}}', web], { encoding: 'utf8' }).trim()).toBe('false')
        }
      } finally { sql(`UPDATE tt.users SET password_hash='${saved}'`) }
      restartWeb()
      await expect.poll(async () => { try { return (await call(page, 'session')).status } catch { return 0 } }, { timeout: 15_000 }).toBe(200)
      await page.reload()
      await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible()
    })
    await proof('valid stored Argon2 m=131072 signs in with password and passkey', async () => {
      const saved = sql('SELECT password_hash FROM tt.users')
      try {
        sql(`UPDATE tt.users SET password_hash='${process.env.TT_AUTH_MAX_PHC}'`)
        await page.getByLabel('Username', { exact: true }).fill('admin')
        await page.getByLabel('Password', { exact: true }).fill(password)
        await page.getByRole('button', { name: 'Continue', exact: true }).click()
        await page.getByRole('button', { name: 'Use passkey', exact: true }).click()
        await signedIn(page)
        await page.getByRole('button', { name: 'Sign out', exact: true }).click()
        await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible()
      } finally { sql(`UPDATE tt.users SET password_hash='${saved}'`) }
    })
    await proof('wrong password audited; repeated failures reach 429 with Retry-After (f)', async () => {
      const c = await csrf(page)
      for (let i = 0; i < 2; i++) expect((await call(page, 'signin', 'POST', { username: 'admin', password: 'incorrect-password' }, c)).status).toBe(401)
      const locked = await call(page, 'signin', 'POST', { username: 'admin', password }, c)
      expect(locked.status).toBe(429); expect(Number(locked.retry)).toBeGreaterThan(0)
      expect(Number(sql("SELECT count(*) FROM tt.audit_log WHERE action='auth.signin.failure' AND detail_json->>'reason'='bad_password'"))).toBeGreaterThanOrEqual(2)
      expect(Number(sql("SELECT count(*) FROM tt.audit_log WHERE action='auth.lockout'"))).toBeGreaterThan(0)
      const otherIP = attackFromOtherIP('correct-password')
      expect(otherIP.statuses).toEqual([429])
      expect(sql('SELECT count(*) FROM tt.sessions')).toBe('0')
      console.log('PASS password account lock refuses correct password from another IP with 429')
      await new Promise(resolve => setTimeout(resolve, (Number(locked.retry) + 1) * 1000))
    })
    await proof('slow POST body permits session GET and full password signin within 3 seconds', async () => {
      // A separate, valid pre-session reaches the CSRF-passed handler without
      // serializing the normal sign-in on its per-ceremony lock.
      const slowContext = await page.context().browser()!.newContext({ ignoreHTTPSErrors: true, baseURL: process.env.TT_AUTH_URL })
      const pre = await slowContext.request.get('/api/session')
      const slowCSRF = (await pre.json()).csrf
      const cookies = await slowContext.cookies()
      // nosemgrep: problem-based-packs.insecure-transport.js-node.bypass-tls-verification.bypass-tls-verification -- e2e test against the local self-signed test server
      const slow = https.request(`${process.env.TT_AUTH_URL}/api/signin`, { method: 'POST', rejectUnauthorized: false, headers: { 'Content-Type': 'application/json', 'Content-Length': '100', Cookie: cookies.map(c => `${c.name}=${c.value}`).join('; '), 'X-TT-CSRF': slowCSRF } })
      slow.on('error', () => {})
      slow.flushHeaders(); slow.write('{')
      const trickle = setInterval(() => slow.write(' '), 1000)
      try {
        await new Promise(resolve => setTimeout(resolve, 250))
        const start = Date.now()
        expect((await call(page, 'session')).status).toBe(200)
        console.log(`PASS slow-body concurrent session GET (${Date.now() - start} ms)`)
        expect(Date.now() - start).toBeLessThan(3000)
        await page.getByLabel('Username', { exact: true }).fill(' ADMIN ')
        await page.getByLabel('Password', { exact: true }).fill(password)
        await page.getByRole('button', { name: 'Continue', exact: true }).click()
        await page.getByRole('button', { name: 'Use passkey', exact: true }).click()
        await signedIn(page)
        expect(Date.now() - start).toBeLessThan(3000)
        expect(slow.destroyed).toBe(false)
        await page.getByRole('button', { name: 'Sign out', exact: true }).click()
      } finally { clearInterval(trickle); slow.destroy(); await slowContext.close() }
    })
    await proof('password then passkey signin succeeds; password alone creates no session (e)', async () => {
      await page.getByLabel('Username', { exact: true }).fill('admin'); await page.getByLabel('Password', { exact: true }).fill(password)
      await page.getByRole('button', { name: 'Continue', exact: true }).click()
      await expect(page.getByRole('button', { name: 'Use passkey', exact: true })).toBeVisible()
      expect(sql('SELECT count(*) FROM tt.sessions')).toBe('0')
      expect(attackFromOtherIP('wrong-password').statuses).toEqual([401, 401, 401, 401])
      const response = page.waitForResponse(r => r.url().endsWith('/api/signin/finish'))
      await page.getByRole('button', { name: 'Use passkey', exact: true }).click()
      const headers = await (await response).headersArray()
      const setCookie = headers.find(h => h.name.toLowerCase() === 'set-cookie' && h.value.startsWith('__Host-tt_session='))?.value || ''
      expect(setCookie.includes('Secure') && setCookie.includes('HttpOnly') && setCookie.includes('SameSite=Strict') && setCookie.includes('Path=/') && !/domain=/i.test(setCookie)).toBe(true)
      await signedIn(page)
      expect(sql("SELECT count(*) FROM tt.audit_log WHERE action='auth.signin.success'")).toBe('4')
      expect(sql("SELECT detail_json->'account_locked_bypassed' FROM tt.audit_log WHERE action='auth.signin.success' ORDER BY id DESC LIMIT 1")).toBe('true')
      console.log('PASS password-authorized passkey step bypasses a later account lock and audits it')
    })
    await proof('passkey add, rename, remove and mode/password changes require fresh reauth (h)', async () => {
      sql("UPDATE tt.sessions SET reauth_at=now()-interval '6 minutes'")
      const c = await csrf(page), keys = (await call(page, 'passkeys')).body
      expect((await call(page, 'passkeys/start', 'POST', { name: 'Second passkey' }, c)).status).toBe(403)
      expect((await call(page, `passkeys/${keys[0].id}`, 'PATCH', { name: 'Renamed' }, c)).status).toBe(403)
      expect((await call(page, `passkeys/${keys[0].id}`, 'DELETE', {}, c)).status).toBe(403)
      expect((await call(page, 'password', 'PUT', { password }, c)).status).toBe(403)
      expect((await call(page, 'mode', 'PUT', { mode: 'passkey-only' }, c)).status).toBe(403)
      await page.getByLabel('Current password', { exact: true }).fill(password)
      await page.getByRole('button', { name: 'Re-authenticate', exact: true }).click()
      await expect(page.getByRole('status')).toHaveText('Saved')
    })
    await proof('second passkey registered on another virtual authenticator (h)', async () => {
      // ExcludeCredentials correctly prevents registering the same authenticator.
      // Use another virtual device, then restore the original device afterwards.
      const saved = await cdp.send('WebAuthn.getCredentials', { authenticatorId })
      await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId })
      authenticatorId = (await cdp.send('WebAuthn.addVirtualAuthenticator', { options: authenticatorOptions })).authenticatorId
      await page.getByLabel('New passkey name', { exact: true }).fill('Second passkey')
      await page.getByRole('button', { name: 'Add passkey', exact: true }).click()
      await expect(page.getByRole('form', { name: 'Passkey Second passkey', exact: true })).toBeVisible()
      await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId })
      authenticatorId = (await cdp.send('WebAuthn.addVirtualAuthenticator', { options: authenticatorOptions })).authenticatorId
      for (const credential of saved.credentials) await cdp.send('WebAuthn.addCredential', { authenticatorId, credential })
    })
    await proof('passkey rename and removal succeed after reauth (h)', async () => {
      const first = page.getByRole('form', { name: 'Passkey First passkey', exact: true })
      await first.getByRole('textbox').fill('Renamed passkey'); await first.getByRole('button', { name: 'Rename', exact: true }).click()
      await expect(page.getByRole('form', { name: 'Passkey Renamed passkey', exact: true })).toBeVisible()
      await page.getByRole('form', { name: 'Passkey Second passkey', exact: true }).getByRole('button', { name: 'Remove', exact: true }).click()
      await expect(page.getByRole('form', { name: 'Passkey Second passkey', exact: true })).toHaveCount(0)
      expect(sql('SELECT count(*) FROM tt.webauthn_credentials')).toBe('1')
    })
    await proof('password+passkey refuses deleting its last passkey', async () => {
      const key = (await call(page, 'passkeys')).body[0]
      expect((await call(page, `passkeys/${key.id}`, 'DELETE', {}, await csrf(page))).status).toBe(400)
      expect(sql('SELECT count(*) FROM tt.webauthn_credentials')).toBe('1')
    })
    await proof('mode rotation preserves reauth time and cannot refresh expired authentication', async () => {
      sql("UPDATE tt.sessions SET reauth_at=now()-interval '4 minutes'")
      const before = sql('SELECT reauth_at FROM tt.sessions')
      expect((await call(page, 'mode', 'PUT', { mode: 'passkey-only' }, await csrf(page))).status).toBe(200)
      expect(sql('SELECT reauth_at FROM tt.sessions')).toBe(before)
      sql("UPDATE tt.sessions SET reauth_at=now()-interval '6 minutes'")
      expect((await call(page, 'mode', 'PUT', { mode: 'password+passkey' }, await csrf(page))).status).toBe(403)
      expect((await call(page, 'password', 'PUT', { password }, await csrf(page))).status).toBe(403)
      // Return to password mode after real passkey reauthentication.
      await page.reload()
      await openAccount(page)
      await page.getByRole('button', { name: 'Re-authenticate', exact: true }).click()
      await expect(page.getByRole('status')).toHaveText('Saved')
      expect((await call(page, 'mode', 'PUT', { mode: 'password+passkey' }, await csrf(page))).status).toBe(200)
      await page.reload()
    })
    await proof('password change succeeds, audits, and the new password signs in', async () => {
      const next = 'Willow!sunset-harbor-8642'
      expect((await call(page, 'password', 'PUT', { password: next }, await csrf(page))).status).toBe(200)
      password = next
      expect(sql("SELECT count(*) FROM tt.audit_log WHERE action='auth.password.change'")).toBe('1')
      await openAccount(page)
      await page.getByRole('button', { name: 'Sign out', exact: true }).click()
      await page.getByLabel('Username', { exact: true }).fill('admin'); await page.getByLabel('Password', { exact: true }).fill(password)
      await page.getByRole('button', { name: 'Continue', exact: true }).click(); await page.getByRole('button', { name: 'Use passkey', exact: true }).click()
      await signedIn(page)
    })
    await proof('passkey-only mode, last-key protection, signin and passkey reauth', async () => {
      await page.getByLabel('Sign-in mode', { exact: true }).selectOption('passkey-only'); await page.getByRole('button', { name: 'Change mode', exact: true }).click()
      await expect(page.getByText('Signed in as admin. Mode: passkey-only.')).toBeVisible()
      const key = (await call(page, 'passkeys')).body[0]
      expect((await call(page, `passkeys/${key.id}`, 'DELETE', {}, await csrf(page))).status).toBe(400)
      await page.getByRole('button', { name: 'Sign out', exact: true }).click()
      // Wait for the UI request to finish rotating the pre-session cookie/token.
      await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible()
    })
    await proof('unknown and passkey-only usernames have identical password failure status and body', async () => {
      const c = await csrf(page)
      const unknown = await call(page, 'signin', 'POST', { username: 'unknown', password }, c)
      await waitUnlocked(page)
      const only = await call(page, 'signin', 'POST', { username: 'admin', password }, c)
      expect(unknown.status).toBe(401); expect(only).toEqual(unknown)
      await waitUnlocked(page)
    })
    await proof('junk assertions from another client IP cannot lock discoverable signin (negative f)', async () => {
      const image = 'mcr.microsoft.com/playwright:v1.66.0-noble@sha256:34fd38488e4367bb217f88795119f8f07eb2822ee8684d7f24d3430945319bbe'
      // Docker's frontend network gives this attacker its own source IP. All
      // requests use the same valid pre-session, CSRF token and real RemoteAddr.
      const attack = `const https=require('node:https');
        function req(path,body,cookie,csrf){return new Promise((resolve,reject)=>{const r=https.request('https://web:8443/api/'+path,{rejectUnauthorized:false,method:body?'POST':'GET',headers:{'Content-Type':'application/json',...(cookie?{Cookie:cookie,'X-TT-CSRF':csrf}:{})}},res=>{let data='';res.on('data',b=>data+=b);res.on('end',()=>resolve({status:res.statusCode,body:JSON.parse(data),cookie:res.headers['set-cookie']}));});r.on('error',reject);r.end(body?JSON.stringify(body):undefined);});}
        (async()=>{const pre=await req('session');const cookie=pre.cookie[0].split(';')[0];let statuses=[];for(let i=0;i<6;i++){await req('signin/passkey',{},cookie,pre.body.csrf);statuses.push((await req('signin/finish',{},cookie,pre.body.csrf)).status);}console.log(JSON.stringify(statuses));})().catch(()=>process.exit(1));`
      const statuses = JSON.parse(execFileSync('docker', ['run', '--rm', '--network', process.env.TT_AUTH_NETWORK!, '--entrypoint', 'node', image, '-e', attack], { encoding: 'utf8' }))
      expect(statuses).toContain(401)
      const c = await csrf(page)
      const result = await call(page, 'signin/passkey', 'POST', {}, c)
      expect(result.status).toBe(200)
      const attacker = sql("SELECT host(ip) FROM tt.audit_log WHERE action='auth.signin.failure' AND detail_json->>'reason'='webauthn_failed' ORDER BY id DESC LIMIT 1")
      expect(attacker).not.toBe(sql("SELECT host(ip) FROM tt.audit_log WHERE action='auth.signin.success' ORDER BY id DESC LIMIT 1"))
    })
    await proof('discoverable signin sends no username or allowCredentials', async () => {
      await page.getByLabel('Passkey only', { exact: true }).check()
      const startResponse = page.waitForResponse(r => r.url().endsWith('/api/signin/passkey'))
      await page.getByRole('button', { name: 'Continue', exact: true }).click()
      const started = await startResponse
      if (started.status() !== 200) console.log(`FAIL discoverable start expected 200, received ${started.status()}`)
      expect(started.status()).toBe(200)
      expect(started.request().postDataJSON()).toEqual({})
      const options = await started.json()
      expect(options.publicKey).not.toHaveProperty('allowCredentials')
    })
    await proof('valid passkey bypasses account lock from another IP and audits account_locked_bypassed (negative g)', async () => {
      const result = attackFromOtherIP('resolved')
      expect(result.statuses).toEqual([401, 401, 401, 401]); expect(result.next).toBe(429); expect(Number(result.retry)).toBeGreaterThan(0)
      const done = page.waitForResponse(r => r.url().endsWith('/api/signin/finish'))
      await page.getByRole('button', { name: 'Use passkey', exact: true }).click()
      expect((await done).status()).toBe(200)
      await signedIn(page)
      expect(sql("SELECT detail_json->'account_locked_bypassed' FROM tt.audit_log WHERE action='auth.signin.success' ORDER BY id DESC LIMIT 1")).toBe('true')
      expect(sql("SELECT count(*) FROM tt.audit_log WHERE action='auth.signin.failure' AND detail_json->>'reason'='webauthn_failed' AND user_id=(SELECT id FROM tt.users WHERE username='admin') AND ip=(SELECT ip FROM tt.audit_log WHERE action='auth.signin.failure' AND detail_json->>'reason'='webauthn_failed' ORDER BY id DESC LIMIT 1)")).toBe('4')
      console.log('PASS resolved invalid signatures return 401 even while account locked; attacker IP then gets 429')
    })
    await proof('passkey reauth refreshes expired authentication', async () => {
      sql("UPDATE tt.sessions SET reauth_at=now()-interval '6 minutes'")
      expect((await call(page, 'passkeys/start', 'POST', { name: 'Blocked' }, await csrf(page))).status).toBe(403)
      const result = attackFromOtherIP('resolved')
      expect(result.statuses).toEqual([401, 401, 401, 401]); expect(result.next).toBe(429)
      await page.getByRole('button', { name: 'Re-authenticate', exact: true }).click()
      await expect(page.getByRole('status')).toHaveText('Saved')
      expect((await call(page, 'passkeys/start', 'POST', { name: 'Allowed' }, await csrf(page))).status).toBe(200)
      expect(sql("SELECT detail_json->'account_locked_bypassed' FROM tt.audit_log WHERE action='auth.signin.success' ORDER BY id DESC LIMIT 1")).toBe('true')
      console.log('PASS valid passkey reauth bypasses account lock and audits account_locked_bypassed')
    })
    await proof('counter regression audited as clone warning and refused', async () => {
      await page.getByRole('button', { name: 'Sign out', exact: true }).click()
      // The authenticator counter will now be lower than the stored value.
      sql("UPDATE tt.webauthn_credentials SET sign_count=100000, record=jsonb_set(record,'{authenticator,signCount}','100000')")
      await page.getByLabel('Passkey only', { exact: true }).check()
      await page.getByRole('button', { name: 'Continue', exact: true }).click(); await page.getByRole('button', { name: 'Use passkey', exact: true }).click()
      await expect(page.getByRole('alert')).toHaveText('authentication failed')
      expect(sql("SELECT count(*) FROM tt.audit_log WHERE action='auth.passkey.clone_warning'")).toBe('1')
      expect(sql('SELECT count(*) FROM tt.sessions')).toBe('0')
      const keys = await cdp.send('WebAuthn.getCredentials', { authenticatorId })
      const count = Math.max(...keys.credentials.map(c => c.signCount))
      sql(`UPDATE tt.webauthn_credentials SET sign_count=${count}, record=jsonb_set(record,'{authenticator,signCount}','${count}')`)
      await waitUnlocked(page)
    })
    await page.getByLabel('Passkey only', { exact: true }).check()
    await page.getByRole('button', { name: 'Continue', exact: true }).click(); await page.getByRole('button', { name: 'Use passkey', exact: true }).click()
    await signedIn(page)
    await proof('all required auth audit actions recorded with user and IP', async () => {
      expect(sql(`SELECT bool_and(EXISTS(SELECT 1 FROM tt.audit_log l WHERE l.action=a.action AND user_id IS NOT NULL AND ip IS NOT NULL)) FROM unnest(ARRAY['auth.setup.started','auth.setup','auth.signin.success','auth.signin.failure','auth.signout','auth.password.change','auth.passkey.add','auth.passkey.remove','auth.passkey.rename','auth.mode.change','auth.lockout','auth.passkey.clone_warning']) AS a(action)`)).toBe('t')
    })
    let expiredHash = ''
    await proof('absolute session expiry via SQL is refused (k)', async () => {
      expiredHash = sql("SELECT encode(id_hash,'hex') FROM tt.sessions LIMIT 1")
      expect(expiredHash).toHaveLength(64)
      sql("UPDATE tt.sessions SET expires_at=now()-interval '1 second'")
      expect((await call(page, 'home')).status).toBe(401)
      expect((await context.cookies()).some(c => c.name === '__Host-tt_session')).toBe(false)
    })
    await page.reload()
    await page.getByLabel('Passkey only', { exact: true }).check()
    await page.getByRole('button', { name: 'Continue', exact: true }).click(); await page.getByRole('button', { name: 'Use passkey', exact: true }).click()
    await signedIn(page)
    await proof('active session survives a throttled SQL last-seen timestamp', async () => {
      sql("UPDATE tt.sessions SET last_seen_at=now()-interval '61 seconds'")
      expect((await call(page, 'home')).status).toBe(200)
    })
    await proof('one-minute idle session expires after real idle timeout (k)', async () => {
      await new Promise(resolve => setTimeout(resolve, 61_000))
      expect((await call(page, 'home')).status).toBe(401)
    })
    await proof('dedicated minute ticker prunes expired row within 2 minutes', async () => {
      await expect.poll(() => sql(`SELECT count(*) FROM tt.sessions WHERE id_hash=decode('${expiredHash}','hex')`), { timeout: 55_000, intervals: [1000] }).toBe('0')
    })
  } catch { throw new Error('Auth contract failed; see PASS/FAIL labels') }
  finally { try { await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId }) } finally { await page.close() } }
})
