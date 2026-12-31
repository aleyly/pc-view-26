import {Miniflare, Response, convertV4MiniflareOptions} from 'miniflare'
import {build} from 'esbuild'
import {SignJWT, exportJWK, generateKeyPair} from 'jose'
import {readFileSync} from 'node:fs'
import assert from 'node:assert/strict'

const team = 'test.cloudflareaccess.com'
const good = await generateKeyPair('RS256'), forged = await generateKeyPair('RS256')
const jwk = {...await exportJWK(good.publicKey), kid: 'k', alg: 'RS256', use: 'sig'}
const token = (aud, {key = good.privateKey, exp = '5m', iss = `https://${team}`} = {}) =>
  new SignJWT({email: 'a@example.com'}).setProtectedHeader({alg: 'RS256', kid: 'k'}).setAudience([aud]).setIssuer(iss).setIssuedAt().setExpirationTime(exp).sign(key)
const bundle = await build({entryPoints: ['cloud/worker.js'], bundle: true, format: 'esm', write: false})

async function site(bindings, run) {
  const mf = new Miniflare(convertV4MiniflareOptions({
    modules: true, script: bundle.outputFiles[0].text, compatibilityDate: '2026-12-01', bindings,
    assets: {directory: 'dist', binding: 'ASSETS', routerConfig: {invoke_user_worker_ahead_of_assets: true, has_user_worker: true}},
    outboundService: request => request.url === `https://${team}/cdn-cgi/access/certs` ? Response.json({keys: [jwk]}) : new Response(null, {status: 500}),
  }))
  const get = (path, jwt, init = {}) => mf.dispatchFetch('https://example.org' + path, {redirect: 'manual', ...init, headers: jwt ? {'Cf-Access-Jwt-Assertion': jwt} : {}})
  try { await run(get) } finally { await mf.dispose() }
}
async function same(response, file) {
  assert.equal(response.status, 200)
  assert.deepEqual(Buffer.from(await response.arrayBuffer()), readFileSync(file))
  assert.equal(response.headers.get('cache-control'), 'private, no-store')
}

await site({}, async get => {
  for (const path of ['/', '/index.html']) assert.equal((await get(path, await token('report'))).status, 503)
  await same(await get('/challenge/'), 'challenge/index.html')
})
await site({ACCESS_TEAM_DOMAIN: team, REPORT_ACCESS_AUD: 'report'}, async get => {
  const report = await token('report')
  await same(await get('/', report), 'index.html')
  await same(await get('/challenge/'), 'challenge/index.html')
  for (const [path, jwt] of [
    ['/'], ['/index.html'], ['/', await token('other')], ['/', 'junk'],
    ['/', await token('report', {key: forged.privateKey})],
    ['/', await token('report', {exp: '-1m'})],
    ['/', await token('report', {iss: 'https://other.cloudflareaccess.com'})],
  ]) assert.equal((await get(path, jwt)).status, 403)
  for (const path of ['/%63hallenge/', '//challenge/', '/cloud/worker.js', '/package.json', '/.git/config']) assert.equal((await get(path, report)).status, 404)
  for (const path of ['/', '/challenge/']) assert.equal((await get(path, report, {method: 'POST'})).status, 405)
})
console.log('PASS')
