import {createRemoteJWKSet, jwtVerify} from 'jose'

let keys, keysFor

// يتحقق من توقيع Cloudflare Access داخل الـWorker نفسه، فلا يكفي الوصول للرابط لتجاوز الدخول.
export async function authorize(request, teamDomain, audience) {
  if (!/^[a-z0-9-]+\.cloudflareaccess\.com$/.test(teamDomain || '') || !audience) return 503
  const token = request.headers.get('Cf-Access-Jwt-Assertion')
  if (!token) return 403
  if (keysFor !== teamDomain) {
    keys = createRemoteJWKSet(new URL(`https://${teamDomain}/cdn-cgi/access/certs`))
    keysFor = teamDomain
  }
  try {
    await jwtVerify(token, keys, {issuer: `https://${teamDomain}`, audience, algorithms: ['RS256'], requiredClaims: ['exp']})
    return 200
  } catch {
    return 403
  }
}

const HEADERS = {
  'Cache-Control': 'private, no-store',
  'X-Robots-Tag': 'noindex, nofollow',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
}
const MESSAGES = {403: 'الدخول غير مسموح', 404: 'الصفحة غير موجودة', 405: 'طلب غير مسموح', 503: 'الموقع مقفل حتى يكتمل إعداد الدخول'}

export function refuse(status) {
  return new Response(MESSAGES[status], {status, headers: {...HEADERS, 'Content-Type': 'text/plain; charset=utf-8'}})
}

export async function serve(request, env, audience) {
  const status = await authorize(request, env.ACCESS_TEAM_DOMAIN, audience)
  return status === 200 ? servePublic(request, env) : refuse(status)
}

// بدون Access: للصفحات التي بياناتها مشفّرة بكلمة مرور داخل الصفحة نفسها فقط.
export async function servePublic(request, env) {
  if (request.method !== 'GET' && request.method !== 'HEAD') return refuse(405)
  const asset = await env.ASSETS.fetch(request)
  const response = new Response(asset.body, asset)
  for (const [name, value] of Object.entries(HEADERS)) response.headers.set(name, value)
  return response
}
