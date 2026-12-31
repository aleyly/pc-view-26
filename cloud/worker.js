import {refuse, serve} from './access.js'

// مسارات محددة بالاسم: أي مسار غيرها مرفوض، ولكل قسم صلاحية دخول مستقلة.
const REPORT = ['/', '/index.html']
const CHALLENGE = ['/challenge', '/challenge/', '/challenge/index.html']

export default {
  fetch(request, env) {
    const {pathname} = new URL(request.url)
    if (REPORT.includes(pathname)) return serve(request, env, env.REPORT_ACCESS_AUD)
    if (CHALLENGE.includes(pathname)) return serve(request, env, env.CHALLENGE_ACCESS_AUD)
    return refuse(404)
  },
}
