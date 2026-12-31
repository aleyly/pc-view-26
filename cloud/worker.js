import {refuse, serve, servePublic} from './access.js'

// مسارات محددة بالاسم: أي مسار غيرها مرفوض، والتقارير تحتاج دخول Access، وتحدي الفروع محمي بكلمة مرور صفحته.
const REPORT = ['/', '/index.html']
const CHALLENGE = ['/challenge', '/challenge/', '/challenge/index.html']

export default {
  fetch(request, env) {
    const {pathname} = new URL(request.url)
    if (REPORT.includes(pathname)) return serve(request, env, env.REPORT_ACCESS_AUD)
    if (CHALLENGE.includes(pathname)) return servePublic(request, env)
    return refuse(404)
  },
}
