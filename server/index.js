/**
 * 星河音乐 · 轻量代理服务
 * 零第三方依赖，仅用 Node 内置模块（http / fetch / crypto / vm）。
 * 职责：绕过 CORS、封装各平台歌单/搜索 API、解析真实播放链接、运行自定义音源脚本。
 *
 * 启动：node server/index.js [port]   默认 8765
 */
'use strict'

const http = require('http')
const fs = require('fs')
const path = require('path')
const vm = require('vm')
const nodeCrypto = require('crypto')
const nodeZlib = require('zlib')
const speaker = require('./speaker')
const dns = require('dns')
const net = require('net')

const PORT = Number(process.argv[2] || process.env.XINGHE_PORT || 8765)
// 默认只监听本机回环地址，避免被直接暴露到公网/局域网；确有需要时用环境变量 XINGHE_HOST 显式指定
const HOST = process.env.XINGHE_HOST || '127.0.0.1'
// 合规模式：默认关闭全部内置音源（含内置第三方音源与随包聚合脚本），仅允许用户自行导入并启用的合法音源
const COMPLIANCE_MODE = process.env.XINGHE_COMPLIANCE !== '0'
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36'
const UA_MOBILE = 'Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 Chrome/120.0 Mobile Safari/537.36'
const DATA_DIR = process.env.XINGHE_DATA_DIR || path.join(__dirname, 'data')
const SOURCES_FILE = path.join(DATA_DIR, 'custom_sources.json')

// 第三方自定义音源脚本可能产生未捕获异常/未处理拒绝（Node 18 默认会直接退出整个进程，导致桌面端白屏）
// 这里统一兜底：只记录日志，保证代理服务存活
process.on('unhandledRejection', (e) => {
  console.error('[未处理的Promise拒绝]', (e && e.message) || e)
})
process.on('uncaughtException', (e) => {
  console.error('[未捕获异常]', (e && e.stack) || e)
})

// ---------------- 工具 ----------------
function send(res, code, data, type) {
  res.writeHead(code, {
    'Content-Type': (type || 'application/json') + '; charset=utf-8',
    'Cache-Control': 'no-cache',
    'X-Content-Type-Options': 'nosniff'
  })
  res.end(typeof data === 'string' || Buffer.isBuffer(data) ? data : JSON.stringify(data))
}
function ok(res, data) { send(res, 200, { code: 0, data }) }
function fail(res, msg, code) { send(res, 200, { code: code || -1, message: String(msg) }) }

async function fetchText(url, opts = {}) {
  const ctrl = new AbortController()
  const timer = setTimeout(() => ctrl.abort(), opts.timeout || 12000)
  try {
    const r = await fetch(url, {
      method: opts.method || 'GET',
      headers: Object.assign({ 'User-Agent': opts.mobile ? UA_MOBILE : UA }, opts.headers || {}),
      body: opts.body,
      redirect: 'follow',
      signal: ctrl.signal
    })
    const buf = Buffer.from(await r.arrayBuffer())
    if (opts.maxBytes && buf.length > opts.maxBytes) throw new Error('响应内容过大')
    return { status: r.status, headers: r.headers, url: r.url, text: () => buf.toString('utf8'), buffer: () => buf }
  } finally { clearTimeout(timer) }
}
async function fetchJson(url, opts) {
  const r = await fetchText(url, opts)
  const t = r.text()
  try { return JSON.parse(t) } catch (e) { throw new Error('响应非JSON: ' + t.slice(0, 80)) }
}

// ---------------- 安全工具（SSRF 防护 / 请求体限制） ----------------
const MAX_BODY_BYTES = 2 * 1024 * 1024
const MAX_SCRIPT_BYTES = 1.5 * 1024 * 1024
const dnsCache = new Map()

function readBody(req, maxBytes) {
  maxBytes = maxBytes || MAX_BODY_BYTES
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0; let done = false
    req.on('data', c => {
      if (done) return
      size += c.length
      if (size > maxBytes) {
        done = true; reject(new Error('请求内容过大'))
        try { req.destroy() } catch (e) {}
        return
      }
      chunks.push(c)
    })
    req.on('end', () => { if (!done) { done = true; resolve(Buffer.concat(chunks).toString('utf8')) } })
    req.on('error', e => { if (!done) { done = true; reject(e) } })
  })
}

function isPrivateIP(ip) {
  const s = String(ip || '').toLowerCase()
  if (!s) return true
  if (s.startsWith('::ffff:')) return isPrivateIP(s.slice(7))
  if (net.isIPv4(s)) {
    const p = s.split('.').map(Number)
    return p[0] === 0 || p[0] === 10 || p[0] === 127 || p[0] >= 224 ||
      (p[0] === 169 && p[1] === 254) ||
      (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
      (p[0] === 192 && p[1] === 168) ||
      (p[0] === 100 && p[1] >= 64 && p[1] <= 127)
  }
  if (net.isIPv6(s)) return s === '::1' || s === '::' || /^f[cd]/.test(s) || /^fe[89ab]/.test(s)
  return true
}

// 只允许访问公网 http/https 地址，拒绝本机/内网/保留地址（防 SSRF 与本地服务被滥用）
async function assertPublicUrl(raw) {
  let u
  try { u = new URL(String(raw || '')) } catch (e) { throw new Error('非法URL') }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('仅允许 http/https 地址')
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase()
  if (!host || host === 'localhost' || /\.(local|internal)$/.test(host)) throw new Error('不允许访问本机或内网地址')
  if (net.isIP(host)) {
    if (isPrivateIP(host)) throw new Error('不允许访问本机或内网地址')
    return u.toString()
  }
  const now = Date.now()
  const hit = dnsCache.get(host)
  let addrs
  if (hit && hit.exp > now) addrs = hit.addrs
  else {
    try { addrs = (await dns.promises.lookup(host, { all: true })).map(x => x.address) }
    catch (e) { throw new Error('域名解析失败: ' + host) }
    dnsCache.set(host, { addrs, exp: now + 5 * 60 * 1000 })
  }
  if (!addrs.length || addrs.some(isPrivateIP)) throw new Error('不允许访问本机或内网地址')
  return u.toString()
}

// ---------------- 歌单分享链接解析 ----------------
// 从任意分享文本 / URL 中提取 { platform, id }
// 返回值里的 candidates 为「跟随跳转后的地址 + 原始分享地址」，兼容 QQ 新版分享页（i2.y.qq.com / y.qq.com/n/ryqq_v2）等
function normalizeShareUrl(u) {
  return String(u || '').trim().replace(/&amp;/gi, '&').replace(/[.,;:!?，。；：！？）)】」』]+$/g, '')
}
async function parseShare(raw) {
  const text = String(raw || '').trim().replace(/&amp;/gi, '&')
  const m = text.match(/https?:\/\/[^\s，,）)】」』]+/i)
  if (!m) throw new Error('未找到链接')
  const url = normalizeShareUrl(m[0])

  let finalUrl = url
  let bodyText = ''
  try {
    const r = await fetchText(url, { mobile: true, timeout: 10000 })
    finalUrl = normalizeShareUrl(cleanInterceptUrl(r.url || url))
    try { bodyText = r.text() || '' } catch (e) {}
  } catch (e) { /* 跟随失败则用原链接继续解析 */ }
  const urls = finalUrl && finalUrl !== url ? [finalUrl, url] : [url]
  const find = (re) => { for (const u of urls) { const mm = u.match(re); if (mm) return mm } return null }
  const has = (re) => urls.some(u => re.test(u))

  // 网易云：music.163.com / 163cn.tv 短链
  if (has(/music\.163\.com|163cn\.tv|163\.com/i)) {
    const mm = find(/[?&#]id=(\d+)/) || find(/playlist\/(\d+)/)
    if (mm) return { platform: 'wy', id: mm[1], url: finalUrl }
  }
  // QQ音乐：y.qq.com/...playlist/{id}、i2.y.qq.com/.../playlist.html?...&id={id}、disstid={id}
  if (has(/(^|\/\/|\.)qq\.com/i) || /qq\.com/i.test(finalUrl)) {
    const mm = find(/[?&#](?:disstid|id)=(\d+)/) || find(/playlist\/(\d+)/) || find(/taoge\/(\d+)/) || find(/dissid=(\w+)/)
    if (mm) return { platform: 'qq', id: mm[1], url: finalUrl }
  }
  // 喜马拉雅：/album/{id} 或 albumId=
  if (has(/ximalaya\.com/i)) {
    const mm = find(/\/album\/(\d+)/) || find(/[?&#]albumId=(\d+)/)
    if (mm) return { platform: 'ximalaya', id: mm[1], url: finalUrl }
  }
  // 汽水音乐（抖音系）：分享链接常为 qishui.douyin.com 短链，需跟随跳转拿到 playlist_id
  if (has(/qishui\.douyin\.com|v\.douyin\.com|douyin\.com/i) || /qishui|music\.douyin\.com/.test(bodyText)) {
    let qid = ''
    const mm = find(/[?&#]playlist_id=(\d+)/) || find(/[?&#](?:id|music_id)=(\d+)/)
    if (mm) qid = mm[1]
    if (!qid && bodyText) qid = extractQishuiId(bodyText)
    if (qid) {
      const qurl = /[?&]playlist_id=\d+/.test(finalUrl) ? finalUrl : `https://music.douyin.com/qishui/share/playlist?playlist_id=${qid}`
      return { platform: 'qishui', id: qid, url: qurl }
    }
    // 短链页面在部分环境（如 CapacitorHttp）拿不到最终跳转地址，保留原短链交给 qishuiPlaylist 再解析
    return { platform: 'qishui', id: '', url: /qishui|douyin/.test(finalUrl) ? finalUrl : url }
  }
  // 酷狗 / 酷我
  const idm = find(/[?&#]id=(\d+)/)
  if (has(/kugou\.com/i)) return { platform: 'kg', id: idm ? idm[1] : '', url: finalUrl }
  if (has(/kuwo\.cn/i)) return { platform: 'kw', id: idm ? idm[1] : '', url: finalUrl }
  throw new Error('无法识别的歌单链接: ' + finalUrl)
}
// 安卓 WebView 下 CapacitorHttp 可能把响应 URL 改写为拦截器地址，这里还原真实目标地址
function cleanInterceptUrl(u) {
  const s = String(u || '')
  if (!/_capacitor_http_interceptor_/i.test(s)) return s
  const mm = s.match(/[?&]u=([^&]+)/i)
  if (mm) { try { return decodeURIComponent(mm[1]) } catch (e) { /* ignore */ } }
  return s
}

// ---------------- 平台 API ----------------
async function wyPlaylist(id) {
  const d = await fetchJson(`https://music.163.com/api/v6/playlist/detail?id=${id}`, {
    headers: { 'Referer': 'https://music.163.com/' }
  })
  if (d.code !== 200 || !d.playlist) throw new Error('网易歌单获取失败: ' + (d.message || d.code))
  const pl = d.playlist
  let tracks = pl.tracks || []
  const ids = (pl.trackIds || []).map(t => t.id)
  if (ids.length > tracks.length) {
    try {
      const all = []
      for (let i = 0; i < ids.length; i += 100) {
        const batch = ids.slice(i, i + 100)
        const d = await fetchJson(`https://music.163.com/api/song/detail?ids=${encodeURIComponent(JSON.stringify(batch))}`, {
          headers: { 'Referer': 'https://music.163.com/' }
        })
        if (d.songs && d.songs.length) all.push(...d.songs)
      }
      if (all.length) tracks = all
    } catch (e) { /* 补全失败则用已有 tracks */ }
  }
  return {
    platform: 'wy', id: pl.id, name: pl.name,
    creator: (pl.creator || {}).nickname || '',
    cover: (pl.coverImgUrl || pl.cover || '').replace(/^http:/, 'https:'),
    description: pl.description || '',
    total: pl.trackCount || tracks.length,
    songs: tracks.map(t => ({
      id: String(t.id), name: t.name, platform: 'wy',
      artists: (t.artists || t.ar || []).map(a => a.name).join('/'),
      album: (t.album || t.al).name || '',
      duration: Math.floor((t.duration || t.dt || 0) / 1000),
      pic: (t.album && t.album.picUrl || '').replace(/^http:/, 'https:')
    
    })).filter(s => s.name && !isJunkSong(s) && !(s.duration > 0 && s.duration < 45))
  }
}

// 搜索结果去噪：过滤 KTV / 翻唱 / 试听 / 伴奏 / 钢琴版 / DJ 版等翻录、改编结果
const JUNK_SONG_RE = /(ktv|karaoke|伴奏|消音|试听|铃声|翻唱|翻自|cover|原唱|女声|女生|男声|男生|女版|男版|piano|钢琴|吉他版|吉他曲|古筝|纯音乐|纯享|弦乐|史诗版|史詩版|爵士版|民谣版|电音版|清唱|戏腔|烟嗓|空灵|治愈版|温柔版|氛围版|dj版|dj mix|remix|串烧|片段|高潮版|抖音版|降调|升调|变速|降速|加速版|sped up|slowed|慢摇|舞曲|夜店|车载|环绕声|3d环绕|粤语版|粤语抖音|粤语翻|粤语女|粤语男|戏曲版|深情版|尤克里里|指弹|娃娃音|童声|热播)/i
const JUNK_BRACKET_RE = /[（(【\[]\s*(?:dj|ktv|翻唱|伴奏|试听|粤语|女声|男声|女版|男版|钢琴|吉他|古筝|戏曲|深情|纯音乐)[^）)】\]]*[）)】\]]/i
const JUNK_ARTIST_RE = /^\s*dj(?![a-z])/i
function isJunkSong(t) {
  const text = String(t.name || '') + ' ' + String(t.album || '')
  if (JUNK_SONG_RE.test(text) || JUNK_BRACKET_RE.test(text)) return true
  return String(t.artists || '').split('/').some(a => JUNK_ARTIST_RE.test(a))
}
function dedupeSongs(list) {
  const seen = new Set(); const out = []
  for (const s of list) {
    const k = (s.id || '') + '|' + normKw(s.name) + '|' + normKw(s.artists)
    if (seen.has(k)) continue
    seen.add(k); out.push(s)
  }
  return out
}
function mapWySong(t) {
  return {
    id: String(t.id), name: t.name, platform: 'wy',
    artists: (t.artists || []).map(a => a.name).join('/'),
    album: (t.album || {}).name || '',
    duration: Math.floor((t.duration || 0) / 1000),
    pic: (t.album && t.album.picUrl || '').replace(/^http:/, 'https:')
  }
}

// 网易搜索（两个接口互备）：web 接口偶发限流/校验失败时自动换 cloudsearch
function mapWyCloudSong(t) {
  const ar = Array.isArray(t.ar) ? t.ar : (Array.isArray(t.artists) ? t.artists : [])
  const al = t.al || t.album || {}
  return {
    id: String(t.id || ''), name: t.name || '', platform: 'wy',
    artists: ar.map(a => (a && a.name) || '').filter(Boolean).join('/'),
    album: al.name || '',
    duration: Math.floor((Number(t.dt || t.duration) || 0) / 1000),
    pic: String(al.picUrl || '').replace(/^http:/, 'https:')
  }
}
function mapWyAny(t) {
  const isWeb = t && (Array.isArray(t.artists) || (t.album && typeof t.album === 'object'))
  return isWeb ? mapWySong(t) : mapWyCloudSong(t)
}
// 被限流/异常的端点临时跳过 2 分钟，避免每次搜索都卡在失效接口上
const wySearchBadUntil = {}
async function wySearchRaw(keyword, limit, type, offset) {
  const q = `s=${encodeURIComponent(keyword)}&type=${type}&offset=${offset || 0}&total=true&limit=${limit}`
  const headers = { 'Referer': 'https://music.163.com/' }
  const key = type === 1000 ? 'playlists' : 'songs'
  const eps = [
    ['web', `https://music.163.com/api/search/get/web?${q}`],
    ['cloud', `https://music.163.com/api/cloudsearch/pc?${q}`],
    ['get', `https://music.163.com/api/search/get?${q}`]
  ]
  let lastErr = null
  for (const [name, url] of eps) {
    if (wySearchBadUntil[name] && Date.now() < wySearchBadUntil[name]) continue
    try {
      const d = await fetchJson(url, { headers, timeout: 6000 })
      const blocked = d && (Number(d.code) === 405 || d.code === -460 || d.code === -462 || /操作频繁|Cheating/i.test(String(d.message || d.msg || '')))
      if (blocked) {
        wySearchBadUntil[name] = Date.now() + 120000
        lastErr = new Error(String(d.message || d.msg || '搜索接口受限'))
        continue
      }
      const r = d && d.result
      if (r && Array.isArray(r[key])) return { r, key }
      wySearchBadUntil[name] = Date.now() + 60000
      lastErr = new Error((d && d.message) || ('返回异常 code=' + (d && d.code)))
    } catch (e) {
      wySearchBadUntil[name] = Date.now() + 60000
      lastErr = e
    }
  }
  throw lastErr || new Error('网易搜索暂不可用')
}
// QQ 音乐搜索兜底（网易接口被限流/校验时保证搜索可用）
async function qqSearchSongs(keyword, limit) {
  limit = Math.min(Number(limit) || 20, 50)
  const d = await fetchJson(`https://c.y.qq.com/soso/fcgi-bin/client_search_cp?p=1&n=${Math.min(50, limit * 2 + 10)}&w=${encodeURIComponent(keyword)}&format=json&cr=1&new_json=1&t=0`, {
    headers: { 'Referer': 'https://y.qq.com/' }, timeout: 10000
  })
  const list = (((d || {}).data || {}).song || {}).list || []
  if (!Array.isArray(list)) throw new Error('QQ 搜索返回异常')
  const songs = list.map(s => ({
    id: String(s.mid || s.id || ''), name: s.name || s.title || '', platform: 'qq',
    artists: (s.singer || []).map(x => x.name).filter(Boolean).join('/'),
    album: (s.album && s.album.name) || '',
    duration: Number(s.interval) || 0,
    pic: (s.album && s.album.mid) ? ('https://y.gtimg.cn/music/photo_new/T002R300x300M000' + s.album.mid + '.jpg') : ''
  })).filter(s => s.id && s.name && !isJunkSong(s))
  return { platform: 'qq', keyword, songs: dedupeSongs(songs).slice(0, limit) }
}
async function wySearch(keyword, limit, keepJunk) {
  limit = Math.min(Number(limit) || 20, 50)
  const fetchN = keepJunk ? limit : Math.min(50, limit * 2 + 10)
  const first = await wySearchRaw(keyword, fetchN, 1, 0)
  let songs = (first.r.songs || []).map(mapWyAny)
  if (!keepJunk) {
    songs = songs.filter(s => !isJunkSong(s))
    // 过滤后数量偏少时再补一页（最多两页），尽量给出足够的干净结果
    if (songs.length < Math.min(limit, 12)) {
      try {
        const d2 = await wySearchRaw(keyword, 50, 1, fetchN)
        songs = songs.concat((d2.r.songs || []).map(mapWyAny).filter(s => !isJunkSong(s)))
      } catch (e) { /* 补页失败忽略 */ }
    }
    songs = dedupeSongs(songs)
  }
  return { platform: 'wy', keyword, songs: songs.slice(0, limit) }
}

// 歌单搜索（网易云 type=1000，双接口互备）
async function wyPlaylistSearch(keyword, limit) {
  limit = Math.min(Number(limit) || 20, 50)
  let r
  try {
    const res = await wySearchRaw(keyword, limit, 1000, 0)
    r = res.r
  } catch (e) {
    throw new Error('歌单搜索暂不可用（' + ((e && e.message) || '网络异常') + '）')
  }
  const list = (r.playlists || []).map(x => ({
    id: String(x.id), name: x.name, platform: 'wy',
    cover: String(x.coverImgUrl || x.cover || '').replace(/^http:/, 'https:'),
    creator: ((x.creator || {}).nickname) || '',
    playCount: x.playCount || x.playcount || 0,
    trackCount: x.trackCount || 0,
    description: x.description || ''
  }))
  return { platform: 'wy', keyword, total: r.playlistCount || r.playlist_count || list.length, list }
}

// QQ 音乐歌单搜索（musicu.fcg search_type=3）
async function qqPlaylistSearch(keyword, limit) {
  limit = Math.min(Number(limit) || 20, 50)
  const body = {
    comm: { ct: '19', cv: '1859', uin: '0' },
    req: { module: 'music.search.SearchCgiService', method: 'DoSearchForQQMusicDesktop', param: { num_per_page: limit, page_num: 1, query: keyword, search_type: 3 } }
  }
  const d = await fetchJson('https://u.y.qq.com/cgi-bin/musicu.fcg', {
    method: 'POST', headers: { 'Referer': 'https://y.qq.com/', 'Content-Type': 'application/json' },
    body: JSON.stringify(body), timeout: 10000
  })
  const data = d && d.req && d.req.data
  const sl = data && data.body && data.body.songlist
  if (!sl || !Array.isArray(sl.list)) throw new Error('QQ 音乐歌单搜索暂不可用')
  const list = sl.list.map(x => ({
    id: String(x.dissid || x.docid || ''), name: x.dissname || '', platform: 'qq',
    cover: String(x.imgurl || '').replace(/^http:/, 'https:').replace(/^\/\//, 'https://'),
    creator: (x.creator && x.creator.name) || '',
    playCount: Number(x.listennum) || 0,
    trackCount: Number(x.song_count) || 0,
    description: x.introduction || ''
  })).filter(x => x.id && x.name)
  return { platform: 'qq', keyword, total: Number(sl.total) || list.length, list }
}

// ---------------- 歌词（网易 / QQ / 酷狗兜底） ----------------
const lyricCache = new Map()
async function wyLyricById(id) {
  if (!id) return { lyric: '', tlyric: '' }
  const hit = lyricCache.get(String(id))
  if (hit) return hit
  const d = await fetchJson(`https://music.163.com/api/song/lyric?id=${id}&lv=1&kv=1&tv=-1`, {
    headers: { 'Referer': 'https://music.163.com/' }, timeout: 10000
  })
  let lyric = (d.lrc && d.lrc.lyric) || ''
  // 少数歌曲返回 JSON 形式歌词，统一转成 LRC 文本
  if (lyric.trim().startsWith('{')) {
    try {
      const j = JSON.parse(lyric)
      lyric = j.lyric || (Array.isArray(j.c) ? j.c.map(x => x.tx || '').join('') : '')
    } catch (e) { lyric = '' }
  }
  const out = { lyric, tlyric: (d.tlyric && d.tlyric.lyric) || '' }
  lyricCache.set(String(id), out)
  if (lyricCache.size > 300) lyricCache.delete(lyricCache.keys().next().value)
  return out
}
function b64ToUtf8(b64) {
  try {
    if (typeof Buffer !== 'undefined') return Buffer.from(String(b64 || ''), 'base64').toString('utf8')
    const bin = atob(String(b64 || ''))
    const bytes = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i)
    return new TextDecoder('utf-8').decode(bytes)
  } catch (e) { return '' }
}
function decodeHtmlKeepLines(s) {
  return String(s || '')
    .replace(/&#(\d+);/g, (m, n) => { try { return String.fromCharCode(Number(n)) } catch (e) { return m } })
    .replace(/&quot;/gi, '"').replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, '<').replace(/&gt;/gi, '>').replace(/&nbsp;/gi, ' ').replace(/&amp;/gi, '&')
}
async function qqLyric(mid) {
  if (!mid) return { lyric: '', tlyric: '' }
  const d = await fetchJson(`https://c.y.qq.com/lyric/fcgi-bin/fcg_query_lyric_new.fcg?songmid=${encodeURIComponent(mid)}&format=json&nobase64=1`, {
    headers: { 'Referer': 'https://y.qq.com/' }, timeout: 8000
  })
  return { lyric: decodeHtmlKeepLines(d.lyric || ''), tlyric: decodeHtmlKeepLines(d.trans || '') }
}
async function kugouLyric(name, artists, duration) {
  if (!name) return { lyric: '' }
  const durMs = Math.round((Number(duration) || 0) * 1000)
  const fetchCands = async (kw) => {
    try {
      const d = await fetchJson(`https://krcs.kugou.com/search?ver=1&man=yes&client=mobi&keyword=${encodeURIComponent(kw)}${durMs ? '&duration=' + durMs : ''}&hash=`, { mobile: true, timeout: 8000 })
      return (d.candidates || [])
    } catch (e) { return [] }
  }
  let cands = await fetchCands((name + ' ' + (artists || '')).trim())
  if (!cands.length && artists) cands = await fetchCands(name)
  cands = cands.filter(c => c && c.id && c.accesskey)
  if (!cands.length) return { lyric: '' }
  const target = normKw(name)
  const score = (c) => {
    let sc = 0
    if (normKw(c.song) === target) sc += 10
    else if (titleMatch(c.song, name)) sc += 4
    if (artists && artistMatch(artists, c.singer)) sc += 6
    if (durMs && c.duration) {
      const diff = Math.abs(Number(c.duration) - durMs)
      if (diff < 3000) sc += 4
      else if (diff < 12000) sc += 1
    }
    if (/翻唱|伴奏|试听|铃声|dj|remix/i.test(String(c.song || '') + ' ' + String(c.singer || ''))) sc -= 8
    return sc
  }
  cands.sort((a, b) => score(b) - score(a))
  if (score(cands[0]) <= 0) return { lyric: '' }
  const top = cands[0]
  const dl = await fetchJson(`https://lyrics.kugou.com/download?ver=1&client=pc&id=${encodeURIComponent(top.id)}&accesskey=${encodeURIComponent(top.accesskey)}&fmt=lrc&charset=utf8`, { mobile: true, timeout: 8000 })
  return { lyric: b64ToUtf8(dl.content || '') }
}
// 在网易搜索候选里找「原曲」并取歌词；必须歌词非空才算命中（避免匹配到无歌词的翻唱/钢琴版）
async function wyLyricMatch(song) {
  const target = normKw(song.name)
  if (!target) return null
  const queries = []
  const withArtist = (song.name + ' ' + (song.artists || '')).trim()
  if (withArtist) queries.push(withArtist)
  if (song.name && song.name !== withArtist) queries.push(song.name)
  const all = []
  const seen = new Set()
  for (const q of queries) {
    try {
      const r = await wySearch(q, 15)
      for (const s of (r.songs || [])) { if (!seen.has(s.id)) { seen.add(s.id); all.push(s) } }
      if (all.length >= 10) break
    } catch (e) { /* 下一个关键词 */ }
  }
  const strict = all.filter(s => {
    if (normKw(s.name) !== target) return false
    if (isJunkSong(s)) return false
    if (song.artists && !artistMatch(song.artists, s.artists)) return false
    if (song.duration && s.duration) {
      const e = Number(song.duration), d = Number(s.duration)
      if (e >= 60 && Math.abs(d - e) > Math.max(15, e * 0.15)) return false
    }
    return true
  })
  let cand = strict
  if (!cand.length) {
    // 放宽：歌名包含匹配 + 歌手匹配，仍排除翻唱/伴奏
    cand = all.filter(s => !isJunkSong(s) && !!(song.artists && artistMatch(song.artists, s.artists)) && titleMatch(s.name, song.name))
  }
  if (!cand.length) return null
  if (song.duration) cand.sort((a, b) => Math.abs((a.duration || 0) - song.duration) - Math.abs((b.duration || 0) - song.duration))
  for (const c of cand.slice(0, 3)) {
    try {
      const r = await wyLyricById(String(c.id))
      if (r.lyric && r.lyric.trim()) return { id: String(c.id), lyric: r.lyric, tlyric: r.tlyric || '' }
    } catch (e) { /* 试下一首 */ }
  }
  return null
}
// 解析歌词：网易直取/精确匹配 → QQ 官方 → 酷狗兜底，任一路径有非空歌词即返回
async function getLyricBase(song) {
  const platform = song.platform || 'wy'
  const idStr = String(song.id || '')
  // 1) 网易歌曲：数字 id 直取
  if (platform === 'wy' && /^\d+$/.test(idStr)) {
    try {
      const r = await wyLyricById(idStr)
      if (r.lyric && r.lyric.trim()) return { lyric: r.lyric, tlyric: r.tlyric || '', matched: idStr }
    } catch (e) { /* 继续兜底 */ }
  }
  // 2) QQ 歌曲：官方歌词（mid）
  if (platform === 'qq' && /^[0-9A-Za-z]{10,}$/.test(idStr)) {
    try {
      const q = await qqLyric(idStr)
      if (q.lyric && q.lyric.trim()) {
        let tlyric = q.tlyric || ''
        if (!tlyric) {
          try { const m = await wyLyricMatch(song); if (m && m.tlyric) tlyric = m.tlyric } catch (e) { /* 无译文 */ }
        }
        return { lyric: q.lyric, tlyric, matched: idStr }
      }
    } catch (e) { /* 继续兜底 */ }
  }
  // 3) 网易搜索精确匹配（有歌词才算）
  try {
    const m = await wyLyricMatch(song)
    if (m && m.lyric) return { lyric: m.lyric, tlyric: m.tlyric || '', matched: m.id }
  } catch (e) { /* 继续兜底 */ }
  // 4) 酷狗歌词兜底
  try {
    const k = await kugouLyric(song.name, song.artists, song.duration)
    if (k.lyric && k.lyric.trim()) return { lyric: k.lyric, tlyric: '', matched: idStr || null }
  } catch (e) { /* 继续兜底 */ }
  // 5) id 可能是 QQ mid（非 qq 平台也再试一次）
  if (platform !== 'qq' && /^[0-9A-Za-z]{10,}$/.test(idStr)) {
    try {
      const q = await qqLyric(idStr)
      if (q.lyric && q.lyric.trim()) return { lyric: q.lyric, tlyric: q.tlyric || '', matched: idStr }
    } catch (e) { /* 无歌词 */ }
  }
  return { lyric: '', tlyric: '', matched: null }
}

// ---------------- 多语种歌词中文译文补全 ----------------
// 主歌词来自 QQ / 酷狗等来源时常缺译文（或只有英文歌有译文）：用网易云同名原曲的译文，
// 按「原文行文本」对齐后补到主歌词的时间轴上（不依赖两边时间戳一致）
function parseLrcLines(text) {
  const out = []
  const re = /\[(\d{1,3}):(\d{1,2})(?:[.:](\d{1,3}))?\]/g
  String(text || '').split(/\r?\n/).forEach(line => {
    const times = []; let m; re.lastIndex = 0
    while ((m = re.exec(line))) {
      const min = +m[1], sec = +m[2]
      let frac = 0
      if (m[3]) frac = m[3].length >= 3 ? +m[3] / 1000 : +m[3] / 100
      times.push(min * 60 + sec + frac)
    }
    const txt = line.replace(re, '').trim()
    if (!txt || !times.length) return
    times.forEach(t => out.push({ t, text: txt }))
  })
  return out.sort((a, b) => a.t - b.t)
}
function lyricLineKey(s) {
  try { return String(s || '').toLowerCase().replace(/[\s\p{P}\p{S}]/gu, '') }
  catch (e) { return String(s || '').toLowerCase().replace(/\s+/g, '') }
}
function buildAlignedTlyric(mainLyric, wyLrc, wyTrans) {
  const main = parseLrcLines(mainLyric)
  const wl = parseLrcLines(wyLrc)
  const wt = parseLrcLines(wyTrans)
  if (!main.length || !wl.length || !wt.length) return ''
  const map = new Map()
  for (const w of wl) {
    let best = '', bd = 0.35
    for (const t of wt) { const d = Math.abs(t.t - w.t); if (d < bd) { bd = d; best = t.text } }
    if (!best || best === w.text) continue
    const k = lyricLineKey(w.text)
    if (k && !map.has(k)) map.set(k, best)
  }
  if (!map.size) return ''
  const picked = []
  for (const m of main) {
    const tr = map.get(lyricLineKey(m.text))
    if (!tr || tr === m.text) continue
    const mm = Math.floor(m.t / 60), ss = m.t - mm * 60
    picked.push('[' + String(mm).padStart(2, '0') + ':' + ss.toFixed(3).padStart(6, '0') + ']' + tr)
  }
  if (picked.length < 2 || picked.length < main.length * 0.2) return ''
  return picked.join('\n')
}
// 网易云同名原曲的「原文 + 译文」：歌名严格同名、排除翻唱试听，歌手优先、时长接近优先（允许不同版本）
async function wyTransFallback(song) {
  const target = normKw(song.name)
  if (!target) return null
  const qs = []
  const withArtist = (song.name + ' ' + (song.artists || '')).trim()
  if (withArtist) qs.push(withArtist)
  if (song.name && song.name !== withArtist) qs.push(song.name)
  const seen = new Set(); const all = []
  for (const q of qs) {
    try {
      const r = await wySearch(q, 15)
      for (const s of (r.songs || [])) if (!seen.has(s.id)) { seen.add(s.id); all.push(s) }
    } catch (e) { /* 下一个关键词 */ }
    if (all.filter(x => normKw(x.name) === target).length >= 4) break
  }
  const dur = Number(song.duration) || 0
  const cands = all.filter(s => {
    if (isJunkSong(s)) return false
    if (normKw(s.name) !== target) return false
    if (dur && s.duration) {
      const diff = Math.abs(Number(s.duration) - dur)
      if (diff > Math.max(25, dur * 0.2)) return false
    }
    return true
  }).map(s => {
    let sc = 0
    if (song.artists && artistMatch(song.artists, s.artists)) sc += 8
    if (dur && s.duration) {
      const diff = Math.abs(Number(s.duration) - dur)
      sc += diff <= 3 ? 6 : diff <= 10 ? 3 : 0
    }
    return { s, sc }
  }).sort((a, b) => b.sc - a.sc)
  for (const { s } of cands.slice(0, 6)) {
    try {
      const r = await wyLyricById(String(s.id))
      if (r.lyric && r.lyric.trim() && r.tlyric && r.tlyric.trim()) return r
    } catch (e) { /* 试下一首 */ }
  }
  return null
}
async function getLyric(song) {
  const res = await getLyricBase(song)
  if (res && res.lyric && !(res.tlyric && res.tlyric.trim())) {
    try {
      const tr = await wyTransFallback(song)
      if (tr) {
        const aligned = buildAlignedTlyric(res.lyric, tr.lyric, tr.tlyric)
        if (aligned) res.tlyric = aligned
      }
    } catch (e) { /* 无译文 */ }
  }
  return res
}

async function wyToplist() {
  const d = await fetchJson('https://music.163.com/api/toplist/detail', { headers: { 'Referer': 'https://music.163.com/' } })
  const list = (d.list || []).map(x => ({
    id: String(x.id), name: x.name,
    cover: (x.coverImgUrl || x.cover || '').replace(/^http:/, 'https:'),
    description: x.description || '',
    updateFrequency: x.updateFrequency || '',
    trackCount: x.trackCount || 0
  }))
  return { platform: 'wy', list }
}

const PLAYLIST_CATS = {
  '热门标签': ['短视频', '经典', '情歌', '伤感', '怀旧', '古风', '网络', '轻音乐'],
  '专区': ['经典老歌专区', '网红专区', 'DJ专区', '轻音乐专区', '国风专区', '影视专区', '铃声专区', '动漫专区', 'K歌专区', '小说专区'],
  '主题': ['短视频', '经典', '情歌', 'BGM', '演唱会', '游戏', '怀旧', '合唱', '网络', '儿童', 'ACG', '影视', '春节', '翻唱', '轻音助眠'],
  '心情': ['伤感', '解压', '励志', '开心', '甜蜜', '兴奋', '安静', '思念']
}
const CAT_ALIAS = { '经典老歌专区': '经典', '网红专区': '网红', 'DJ专区': 'DJ', '轻音乐专区': '轻音乐', '国风专区': '国风', '影视专区': '影视', '铃声专区': '铃声', '动漫专区': '动漫', 'K歌专区': 'K歌', '小说专区': '小说', '轻音助眠': '轻音乐' }

async function wyPlaylists(cat, order, limit, offset) {
  cat = cat || '全部'
  if (CAT_ALIAS[cat]) cat = CAT_ALIAS[cat]
  const sortMode = (order === 'new' || order === '最新') ? 'new' : 'hot'
  // 接口自带的排序并不可靠，且「全部」下最热/最新返回完全相同；
  // 这里取回 100 条候选，严格按「最新=发布时间倒序」「最热=播放次数倒序」本地排序后再分页返回。
  const apiOrder = sortMode === 'new' ? '最新' : '最热'
  const url = `https://music.163.com/api/playlist/list?cat=${encodeURIComponent(cat)}&order=${encodeURIComponent(apiOrder)}&limit=100&offset=0`
  const d = await fetchJson(url, { headers: { 'Referer': 'https://music.163.com/' } })
  const seen = new Set()
  let list = (d.playlists || []).map(x => ({
    id: String(x.id), name: x.name,
    cover: (x.coverImgUrl || x.cover || '').replace(/^http:/, 'https:'),
    creator: ((x.creator || {}).nickname) || '',
    playCount: Number(x.playCount) || 0,
    trackCount: Number(x.trackCount) || 0,
    createTime: Number(x.createTime) || 0,
    updateTime: Number(x.updateTime) || 0,
    description: x.description || ''
  })).filter(x => { if (seen.has(x.id)) return false; seen.add(x.id); return true })
  if (sortMode === 'new') {
    list.sort((a, b) => (b.createTime - a.createTime) || (b.playCount - a.playCount) || (String(b.id) > String(a.id) ? 1 : -1))
  } else {
    list.sort((a, b) => (b.playCount - a.playCount) || (b.createTime - a.createTime) || (String(b.id) > String(a.id) ? 1 : -1))
  }
  const total = list.length
  const off = Math.max(0, Number(offset) || 0)
  const lim = Math.min(Number(limit) || 30, 50)
  return { platform: 'wy', cat, order: sortMode, total, list: list.slice(off, off + lim) }
}

// ---------------- 其他平台歌单（音乐馆） ----------------
// QQ 音乐歌单广场：music.playlist.PlaylistSquare/GetRecommendFeed，本地按「最新=创建时间倒序」「最热=播放次数倒序」排序
let qqFeedCache = { t: 0, list: [] }
async function qqFeedPool() {
  if (qqFeedCache.list.length && Date.now() - qqFeedCache.t < 10 * 60 * 1000) return qqFeedCache.list
  const endpoint = 'https://u.y.qq.com/cgi-bin/musicu.fcg'
  const pages = [0, 20, 40, 60]
  const results = await Promise.allSettled(pages.map(From => fetchJson(endpoint, {
    method: 'POST',
    headers: { 'Referer': 'https://y.qq.com/', 'Content-Type': 'application/json' },
    body: JSON.stringify({ comm: { ct: 24, cv: 4747474 }, req_0: { module: 'music.playlist.PlaylistSquare', method: 'GetRecommendFeed', param: { From, Size: 20 } } }),
    timeout: 12000
  })))
  const seen = new Set(); const list = []
  for (const r of results) {
    if (r.status !== 'fulfilled') continue
    const arr = (((r.value || {}).req_0 || {}).data || {}).List || []
    for (const it of arr) {
      const b = (it && it.Playlist && it.Playlist.basic) || {}
      const id = String(b.tid || '')
      if (!id || seen.has(id)) continue
      seen.add(id)
      const cover = (b.cover && (b.cover.medium_url || b.cover.big_url || b.cover.small_url)) || ''
      list.push({
        id, name: b.title || '', platform: 'qq',
        cover: String(cover).replace(/^http:/, 'https:').replace(/^\/\//, 'https://'),
        creator: (b.creator && b.creator.nick) || '',
        playCount: Number(b.play_cnt) || 0,
        trackCount: Number(b.song_cnt) || 0,
        createTime: (Number(b.create_time) || 0) * 1000,
        updateTime: (Number(b.modify_time) || 0) * 1000,
        description: String(b.desc || '').replace(/<[^>]+>/g, ' ').trim()
      })
    }
  }
  if (list.length) { qqFeedCache = { t: Date.now(), list } }
  return list
}
async function qqPlaylists(order, limit, offset) {
  const sortMode = (order === 'new' || order === '最新') ? 'new' : 'hot'
  const pool = await qqFeedPool()
  if (!pool.length) throw new Error('QQ 音乐歌单暂不可用')
  const list = pool.slice()
  if (sortMode === 'new') list.sort((a, b) => (b.createTime - a.createTime) || (b.playCount - a.playCount) || (String(b.id) > String(a.id) ? 1 : -1))
  else list.sort((a, b) => (b.playCount - a.playCount) || (b.createTime - a.createTime) || (String(b.id) > String(a.id) ? 1 : -1))
  const off = Math.max(0, Number(offset) || 0)
  const lim = Math.min(Number(limit) || 30, 50)
  return { platform: 'qq', cat: '全部', order: sortMode, total: list.length, list: list.slice(off, off + lim) }
}

// 汽水音乐推荐歌单：匿名开放令牌 + discover/mix（每次返回若干推荐歌单，汇总去重后本地排序）
const QISHUI_TOKEN = 'clt.luna.is.number.one'
let qishuiPoolCache = { t: 0, list: [] }
function qishuiCoverUrl(cover) {
  if (!cover) return ''
  if (typeof cover === 'string') return cover
  const urls = Array.isArray(cover.urls) ? cover.urls : []
  if (urls.length) {
    const base = String(urls[0] || '')
    const uri = String(cover.uri || '')
    if (!uri) return base
    return /^https?:/i.test(uri) ? uri : (base.replace(/\/+$/, '') + '/' + uri.replace(/^\/+/, '') + '~tplv-b829550vbb-resize:300:300.image')
  }
  return cover.url || ''
}
async function qishuiPool() {
  if (qishuiPoolCache.list.length && Date.now() - qishuiPoolCache.t < 8 * 60 * 1000) return qishuiPoolCache.list
  const calls = [0, 1, 2].map(() => fetchJson('https://beta-luna.douyin.com/luna/discover/mix', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'access-token': QISHUI_TOKEN, 'User-Agent': 'LunaOpenSDK/1.0.10', 'Referer': 'https://www.qishui.com/' },
    body: JSON.stringify({ count: 20, block_type: 'discover_playlist' }),
    timeout: 12000
  }))
  const results = await Promise.allSettled(calls)
  const seen = new Set(); const list = []
  for (const r of results) {
    if (r.status !== 'fulfilled') continue
    const blocks = (r.value && r.value.inner_block) || []
    for (const b of blocks) {
      if (!b || b.type !== 'discover_playlist') continue
      const res = (b.resources || []).find(x => x && x.type === 'playlist' && x.entity && x.entity.playlist)
      const p = res && res.entity && res.entity.playlist
      if (!p) continue
      const id = String(p.id || b.inner_block_id || '')
      if (!id || seen.has(id)) continue
      seen.add(id)
      const stats = p.stats || {}
      list.push({
        id, name: p.title || p.public_title || b.title || '', platform: 'qishui',
        cover: qishuiCoverUrl(p.url_cover),
        creator: (p.owner && p.owner.nickname) || '汽水音乐',
        playCount: Number(stats.count_collected) || Number(stats.count_visible) || 0,
        trackCount: Number(p.count_tracks || (p.resource_cnt && p.resource_cnt.track_cnt)) || 0,
        createTime: (Number(p.create_time) || 0) * 1000,
        updateTime: (Number(p.update_time) || 0) * 1000,
        description: p.desc || ''
      })
    }
  }
  if (list.length) { qishuiPoolCache = { t: Date.now(), list } }
  return list
}
async function qishuiPlaylists(order, limit, offset) {
  const sortMode = (order === 'new' || order === '最新') ? 'new' : 'hot'
  const pool = await qishuiPool()
  if (!pool.length) throw new Error('汽水音乐歌单暂不可用')
  const list = pool.slice()
  if (sortMode === 'new') list.sort((a, b) => (b.createTime - a.createTime) || (b.playCount - a.playCount) || (String(b.id) > String(a.id) ? 1 : -1))
  else list.sort((a, b) => (b.playCount - a.playCount) || (b.createTime - a.createTime) || (String(b.id) > String(a.id) ? 1 : -1))
  const off = Math.max(0, Number(offset) || 0)
  const lim = Math.min(Number(limit) || 30, 50)
  return { platform: 'qishui', cat: '全部', order: sortMode, total: list.length, list: list.slice(off, off + lim) }
}

// 聚合搜索：网易云 + QQ 音乐同时搜索并交错合并（单平台失败不影响另一平台）
function interleave(a, b) {
  const out = []
  const n = Math.max(a.length, b.length)
  for (let i = 0; i < n; i++) { if (a[i]) out.push(a[i]); if (b[i]) out.push(b[i]) }
  return out
}
async function allSearch(keyword, limit, platform) {
  const lim = Math.min(Number(limit) || 20, 50)
  const pf = (platform === 'qq' || platform === 'wy') ? platform : 'all'
  const [wyR, qqR] = await Promise.allSettled([
    pf === 'qq' ? Promise.resolve(null) : wySearch(keyword, lim),
    pf === 'wy' ? Promise.resolve(null) : qqSearchSongs(keyword, lim)
  ])
  const wySongs = (wyR.status === 'fulfilled' && wyR.value && wyR.value.songs) || []
  const qqSongs = (qqR.status === 'fulfilled' && qqR.value && qqR.value.songs) || []
  let songs = []
  if (pf === 'wy') songs = wySongs
  else if (pf === 'qq') songs = qqSongs
  else songs = interleave(wySongs, qqSongs)
  if (!songs.length) {
    const err = pf === 'wy' ? wyR.reason : (pf === 'qq' ? qqR.reason : (wyR.reason || qqR.reason))
    throw new Error('搜索服务暂不可用：' + ((err && err.message) || '网络异常'))
  }
  return { platform: pf, keyword, songs }
}
async function allPlaylistSearch(keyword, limit, platform) {
  const lim = Math.min(Number(limit) || 20, 50)
  const pf = (platform === 'qq' || platform === 'wy') ? platform : 'all'
  const [wyR, qqR] = await Promise.allSettled([
    pf === 'qq' ? Promise.resolve(null) : wyPlaylistSearch(keyword, lim),
    pf === 'wy' ? Promise.resolve(null) : qqPlaylistSearch(keyword, lim)
  ])
  const wyList = (wyR.status === 'fulfilled' && wyR.value && wyR.value.list) || []
  const qqList = (qqR.status === 'fulfilled' && qqR.value && qqR.value.list) || []
  let list = []
  if (pf === 'wy') list = wyList
  else if (pf === 'qq') list = qqList
  else list = interleave(wyList, qqList)
  if (!list.length) {
    const err = pf === 'wy' ? wyR.reason : (pf === 'qq' ? qqR.reason : (wyR.reason || qqR.reason))
    throw new Error('歌单搜索暂不可用：' + ((err && err.message) || '网络异常'))
  }
  return { platform: pf, keyword, list }
}
// QQ 音乐歌单：musicu.fcg（music.srfDissInfo.aiDissInfo / uniform_get_Dissinfo）
// 兼容新版分享页：i2.y.qq.com/n3/.../playlist.html?id=xxx、y.qq.com/n/ryqq_v2/playlist/xxx
async function qqPlaylist(id) {
  const endpoint = 'https://u.y.qq.com/cgi-bin/musicu.fcg'
  const buildBody = (begin, num) => ({
    comm: { ct: 24, cv: 0 },
    req_1: {
      module: 'music.srfDissInfo.aiDissInfo', method: 'uniform_get_Dissinfo',
      param: { disstid: Number(id), enc_host_uin: '', tag: 1, userinfo: 1, song_begin: begin, song_num: num }
    }
  })
  const call = async (begin, num) => {
    const d = await fetchJson(endpoint, {
      method: 'POST',
      headers: { 'Referer': 'https://y.qq.com/', 'Content-Type': 'application/json' },
      body: JSON.stringify(buildBody(begin, num)), timeout: 15000
    })
    const req = d && d.req_1
    if (!req || req.code !== 0 || !req.data || !req.data.dirinfo) {
      const code = req && req.code != null ? req.code : (d && d.code)
      if (code === 1902 || code === 1901) throw new Error('QQ音乐歌单不存在或未公开')
      throw new Error('QQ音乐歌单获取失败' + (code != null ? '（code ' + code + '）' : '') + '，请确认歌单为公开歌单')
    }
    return req.data
  }
  const first = await call(0, 1000)
  const dir = first.dirinfo || {}
  const total = Number(first.total_song_num || dir.songnum || 0)
  let list = Array.isArray(first.songlist) ? first.songlist : []
  // 超过 1000 首时分页补全
  let guard = 0
  while (list.length > 0 && total > list.length && guard < 12) {
    guard++
    try {
      const more = await call(list.length, Math.min(1000, total - list.length))
      const sl = Array.isArray(more.songlist) ? more.songlist : []
      if (!sl.length) break
      list = list.concat(sl)
    } catch (e) { break }
  }
  if (!list.length && total === 0) throw new Error('该QQ音乐歌单为空或无法访问')
  const songs = dedupeSongs(list.map(t => {
    const al = t.album || {}
    const name = String(t.name || t.title || '').trim()
    return {
      id: String(t.mid || (t.file && t.file.media_mid) || t.id || ''), platform: 'qq',
      name: name || String(t.title || ''),
      artists: (t.singer || []).map(s => s.name).filter(Boolean).join('/'),
      album: String(al.name || al.title || ''),
      duration: Number(t.interval) || 0,
      pic: al.mid ? `https://y.gtimg.cn/music/photo_new/T002R300x300M000${al.mid}.jpg` : ''
    }
  }).filter(s => s.name && !isJunkSong(s) && !(s.duration > 0 && s.duration < 45)))
  return {
    platform: 'qq', id: String(dir.id || id), name: dir.title || 'QQ歌单',
    creator: dir.host_nick || (dir.creator && dir.creator.nick) || '',
    cover: (dir.picurl || dir.picurl2 || '').replace(/^http:/, 'https:'),
    description: dir.desc || '',
    total: total || songs.length, songs
  }
}

// 喜马拉雅专辑（实测 revision/album 可用，含 tracksInfo.tracks）
async function ximalayaPlaylist(id) {
  const d = await fetchJson(`https://www.ximalaya.com/revision/album?albumId=${id}`, {
    headers: { 'Referer': 'https://www.ximalaya.com/' }, timeout: 12000
  })
  if (d.ret !== 200 || !d.data) throw new Error('喜马拉雅专辑获取失败: ' + (d.msg || d.ret))
  const data = d.data
  const main = data.mainInfo || {}
  const anchor = data.anchorInfo || {}
  const ti = data.tracksInfo || {}
  const cover = (main.cover || '').replace(/^\/\//, 'https://')
  const mapTrack = (t) => ({
    id: String(t.trackId), name: t.title, platform: 'ximalaya',
    artists: anchor.anchorName || '喜马拉雅', album: main.albumTitle || '',
    duration: Math.floor((t.duration || 0) / 1000),
    pic: String(t.cover || cover).replace(/^\/\//, 'https://')
  })
  let tracks = ti.tracks || []
  // 尝试补全更多曲目（revision 分页接口若可用）
  const total = ti.trackTotalCount || tracks.length
  if (total > tracks.length) {
    try {
      const more = await fetchJson(`https://www.ximalaya.com/revision/album/tracks?albumId=${id}&pageNum=1&pageSize=${Math.min(total, 100)}&sort=asc`, {
        headers: { 'Referer': 'https://www.ximalaya.com/' }, timeout: 8000
      })
      const list = (more.data && (more.data.tracks || (more.data.tracksInfo && more.data.tracksInfo.tracks))) || []
      if (list.length > tracks.length) tracks = list
    } catch (e) { /* 用 revision/album 已返回的曲目 */ }
  }
  return {
    platform: 'ximalaya', id, name: main.albumTitle || '喜马拉雅专辑',
    creator: anchor.anchorName || '', cover,
    description: Array.isArray(main.crumbs) ? main.crumbs.join(' / ') : String(main.crumbs || ''),
    total, songs: tracks.map(mapTrack)
  }
}

// 汽水音乐歌单：分享页 SSR 数据（music.douyin.com/qishui/share/playlist?playlist_id=...）
function extractBalancedJson(text, start) {
  let depth = 0, inStr = false, esc = false
  for (let i = start; i < text.length; i++) {
    const ch = text[i]
    if (inStr) {
      if (esc) esc = false
      else if (ch === '\\') esc = true
      else if (ch === '"') inStr = false
    } else if (ch === '"') inStr = true
    else if (ch === '{') depth++
    else if (ch === '}') { depth--; if (depth === 0) return text.slice(start, i + 1) }
  }
  return ''
}
function qishuiCover(c) {
  if (!c) return ''
  if (typeof c === 'string') return c.replace(/^http:/, 'https:')
  const base = (c.urls && c.urls[0]) || ''
  if (!c.uri || !base) return ''
  const tpl = c.template_prefix ? '~' + c.template_prefix + '-crop-center:500:500.jpg' : ''
  return (base + c.uri + tpl).replace(/^http:/, 'https:')
}
function extractQishuiId(text) {
  const t = String(text || '')
  let m = t.match(/[?&]playlist_id=(\d+)/) || t.match(/"playlist_id"\s*:\s*"?(\d+)/)
  if (m) return m[1]
  const k = t.match(/_ROUTER_DATA\s*=\s*/)
  if (k) {
    try {
      const d = JSON.parse(extractBalancedJson(t, k.index + k[0].length))
      const pp = d && d.loaderData && d.loaderData.playlist_page
      const pid = pp && pp.playlistInfo && pp.playlistInfo.id
      if (pid) return String(pid)
    } catch (e) { /* 忽略 */ }
  }
  return ''
}
async function qishuiPlaylist(id, url) {
  const cleanUrl = url ? String(url).replace(/&amp;/g, '&') : ''
  let pageUrl = ''
  if (cleanUrl && /[?&]playlist_id=\d+/.test(cleanUrl)) pageUrl = cleanUrl
  else if (id) pageUrl = `https://music.douyin.com/qishui/share/playlist?playlist_id=${encodeURIComponent(id)}`
  else if (cleanUrl && /^https?:\/\//i.test(cleanUrl)) pageUrl = cleanUrl
  else throw new Error('缺少汽水歌单ID')
  const fetchPage = async (u) => {
    let cur = u
    for (let i = 0; i < 4; i++) {
      const r = await fetchText(cur, { mobile: true, timeout: 15000, headers: { 'Referer': 'https://music.douyin.com/' } })
      if (r.status >= 300 && r.status < 400) {
        let loc = ''
        try { loc = r.headers && typeof r.headers.get === 'function' ? (r.headers.get('location') || '') : '' } catch (e) {}
        if (loc) { try { cur = new URL(loc, cur).toString(); continue } catch (e) {} }
      }
      return r.text()
    }
    return ''
  }
  let html = await fetchPage(pageUrl)
  // 拿到的若是短链跳转页 / 无 SSR 数据，尝试提取 playlist_id 后请求正式分享页
  if (!/_ROUTER_DATA\s*=/.test(html)) {
    const pid = extractQishuiId(html) || id
    if (!pid) throw new Error('汽水歌单链接解析失败（未获取到歌单ID），请重新从汽水音乐分享歌单链接')
    const rush = `https://music.douyin.com/qishui/share/playlist?playlist_id=${encodeURIComponent(pid)}`
    if (rush !== pageUrl) html = await fetchPage(rush)
  }
  const key = html.match(/_ROUTER_DATA\s*=\s*/)
  if (!key) throw new Error('汽水歌单页面无法解析（未找到歌单数据），请确认链接是公开歌单分享链接')
  const jsonText = extractBalancedJson(html, key.index + key[0].length)
  let d
  try { d = JSON.parse(jsonText) } catch (e) { throw new Error('汽水歌单数据解析失败') }
  const pp = d && d.loaderData && d.loaderData.playlist_page
  if (!pp) throw new Error('汽水歌单页面未返回歌单数据，可能歌单已删除或未公开')
  const info = pp.playlistInfo || {}
  const owner = info.owner || {}
  const plCover = qishuiCover(info.url_cover)
  const songs = []
  for (const m of (pp.medias || [])) {
    const en = (m && m.entity) || {}
    let s = null
    if (m.type === 'track' && en.track) {
      const t = en.track
      s = {
        id: String(t.id || ''), name: String(t.name || '').trim(),
        artists: (t.artists || []).map(a => a.name).filter(Boolean).join('/'),
        album: (t.album && t.album.name) || '',
        duration: Math.round((t.duration || 0) / 1000),
        pic: qishuiCover(t.album && t.album.url_cover) || plCover
      }
    } else if (m.type === 'video' && en.video) {
      const v = en.video
      s = {
        id: String(v.video_id || v.id || m.id || ''), name: String(v.title || '').trim(),
        artists: (v.artists || []).map(a => a.name).filter(Boolean).join('/'),
        album: '',
        duration: Math.round((v.duration || 0) / 1000),
        pic: qishuiCover(v.cover_url) || qishuiCover(v.share_cover_url) || (typeof v.image_url === 'string' ? v.image_url : '') || plCover
      }
    }
    if (s && s.name && !isJunkSong(s) && !(s.duration > 0 && s.duration < 45)) { s.platform = 'qishui'; songs.push(s) }
  }
  if (!songs.length) throw new Error('汽水歌单为空或页面结构已变化')
  return {
    platform: 'qishui', id: String(info.id || id || ''), name: info.title || '汽水歌单',
    creator: owner.nickname || '', cover: plCover || songs[0].pic || '',
    description: '', total: info.count_tracks || songs.length, songs
  }
}

// ---------------- 播放链接解析（内置源，迁移自落雪音源） ----------------
const cache = new Map()
const CACHE_TTL = 6 * 3600e3
function cacheGet(k) { const e = cache.get(k); if (!e) return null; if (Date.now() - e.t > CACHE_TTL) { cache.delete(k); return null } return e.v }
function cacheSet(k, v) { cache.set(k, { v, t: Date.now() }); if (cache.size > 800) cache.delete(cache.keys().next().value) }

function normKw(s) { return String(s || '').replace(/\([^)]*\)|（[^）]*）/g, '').replace(/\s+/g, '').replace(/[^\p{L}\p{N}]/gu, '').toLowerCase() }
function titleMatch(a, b) { const x = normKw(a), y = normKw(b); return !x || !y || x.indexOf(y) >= 0 || y.indexOf(x) >= 0 }
function decodeEnt(s) {
  return String(s || '')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/\\+u0026/g, '&')
    .replace(/&#(\d+);/g, (m, n) => { try { return String.fromCharCode(Number(n)) } catch (e) { return m } })
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/\s+/g, ' ')
    .trim()
}
function artistMatch(target, item) {
  const x = normKw(target).replace(/_/g, '')
  const y = normKw(item).replace(/_/g, '')
  if (!x || !y) return true
  return x === y || x.indexOf(y) >= 0 || y.indexOf(x) >= 0
}
// 识别试听/铃声片段：短于 45 秒，或明显短于原曲时长（<55%）
function isPreviewDuration(dur, expected) {
  const d = Number(dur) || 0, e = Number(expected) || 0
  if (!d) return false
  if (d < 45) return true
  if (e >= 90 && d < e * 0.55) return true
  return false
}

async function qqOfficial(song) {
  const mid = String(song.id || '')
  if (!/^[0-9A-Za-z]{10,}$/.test(mid)) throw new Error('缺少QQ歌曲mid')
  const body = {
    req_0: { module: 'vkey.GetVkeyServer', method: 'CgiGetVkey', param: { guid: '10000', songmid: [mid], songtype: [0], uin: '0', loginflag: 1, platform: '20' } },
    comm: { uin: 0, format: 'json', ct: 24, cv: 0 }
  }
  const d = await fetchJson('https://u.y.qq.com/cgi-bin/musicu.fcg', {
    method: 'POST',
    headers: { 'Referer': 'https://y.qq.com/', 'Content-Type': 'application/json' },
    body: JSON.stringify(body), timeout: 8000
  })
  const data = d && d.req_0 && d.req_0.data
  const info = data && data.midurlinfo && data.midurlinfo[0]
  const purl = info && info.purl
  if (!purl) throw new Error('QQ官方无免费链接')
  const sip = (data.sip && data.sip[0]) || 'https://ws.stream.qqmusic.qq.com/'
  return { url: sip + purl, quality: '128k', source: 'QQ官方' }
}

// 仅在网易搜索中寻找「歌名完全相同 + 歌手匹配 + 时长接近」的原曲，找不到直接失败，不用翻唱/近似结果顶替
async function wyMatchSong(song) {
  const target = normKw(song.name)
  if (!target) return null
  let songs = []
  const queries = []
  const withArtist = (song.name + ' ' + (song.artists || '')).trim()
  if (withArtist) queries.push(withArtist)
  if (song.name && song.name !== withArtist) queries.push(song.name)
  for (const q of queries) {
    try {
      const r = await wySearch(q, 20)
      if (r.songs && r.songs.length) { songs = r.songs; break }
    } catch (e) { /* 试下一个关键词 */ }
  }
  const cand = songs.filter(s => {
    if (normKw(s.name) !== target) return false
    if (isJunkSong(s)) return false
    if (song.artists && !artistMatch(song.artists, s.artists)) return false
    if (song.duration && s.duration) {
      const e = Number(song.duration), d = Number(s.duration)
      if (e >= 60 && Math.abs(d - e) > Math.max(12, e * 0.12)) return false
    }
    return true
  })
  if (!cand.length) return null
  if (song.duration) cand.sort((a, b) => Math.abs((a.duration || 0) - song.duration) - Math.abs((b.duration || 0) - song.duration))
  return cand[0]
}

async function suyin163(song, platform) {
  let id = ''
  if ((!platform || platform === 'wy') && /^\d+$/.test(String(song.id || ''))) id = String(song.id)
  else {
    const hit = await wyMatchSong(song)
    if (!hit) throw new Error('未找到匹配的原曲')
    id = String(hit.id)
  }
  const d = await fetchJson(`https://oiapi.net/api/Music_163?id=${id}`, { timeout: 8000 })
  const items = (d.data && (d.data.items || d.data)) || []
  const first = Array.isArray(items) ? items[0] : null
  if (!first || !first.url) throw new Error('付费歌或无链接')
  return { url: first.url, quality: '128k', source: '网易音乐' }
}

// 溯音酷我：第三方接口按「歌名 歌手」搜索，严格校验歌名/歌手/时长，避免错配
const SUYIN_KUWO_BR = { '128k': 7, '192k': 5, '320k': 3, flac: 1 }
async function suyinKuwo(song, quality) {
  const q = SUYIN_KUWO_BR[quality] ? quality : '128k'
  const br = SUYIN_KUWO_BR[q]
  const keys = []
  if (song.name && song.artists) keys.push(song.name + ' ' + song.artists)
  if (song.name) keys.push(song.name)
  let last = null
  for (const kw of keys) {
    try {
      const d = await fetchJson(`https://oiapi.net/api/Kuwo?msg=${encodeURIComponent(kw)}&n=1&br=${br}`, { mobile: true, timeout: 8000 })
      let url = d && d.data && d.data.url
      const ds = (d && d.data && d.data.song) || ''
      const dArtist = (d && d.data && d.data.singer) || ''
      if (!url && d && d.message) {
        const um = String(d.message).match(/音乐链接[：:](\S+)/); if (um) url = um[1]
      }
      if (!url || !/^https?:\/\//i.test(url)) throw new Error('无链接')
      if (ds && !titleMatch(ds, song.name)) throw new Error('歌曲不匹配')
      if (ds && song.artists && dArtist && !artistMatch(song.artists, dArtist)) throw new Error('歌手不匹配')
      if (song.duration > 0 && d && d.data && Number(d.data.time) > 0) {
        const diff = Math.abs(Number(d.data.time) - Number(song.duration))
        if (diff > 15) throw new Error('时长不匹配')
      }
      return { url, quality: q, source: '溯音酷我' }
    } catch (e) { last = e }
  }
  throw last || new Error('溯音酷我失败')
}

// ---------------- 自定义音源沙箱引擎 ----------------
// 在 vm 沙箱中运行落雪（LX）协议 JS：注入 globalThis.lx（含 utils/currentScriptInfo 等常用能力）并捕获 request handler
const sourceStore = new Map() // id -> {id, code, name, version, platforms, enabled, handler}
const BUNDLED_SRC_DIR = path.join(__dirname, '..', 'web', 'sources')
const BUNDLED_SOURCES = [
  { id: 'builtin_doubao', file: 'doubao.js', label: '豆包聚合音源' }
]

// 从脚本头部注释读取 @name / @version（部分脚本 inited 不上报 name/version）
function headerMeta(code) {
  const head = String(code || '').slice(0, 2000)
  const pick = (k) => { const m = head.match(new RegExp('@' + k + '\\s+([^\\r\\n*]+)')); return m ? m[1].trim() : '' }
  return { name: pick('name'), version: pick('version') }
}

function headersToObject(h) {
  const o = {}
  try { h.forEach((v, k) => { o[String(k).toLowerCase()] = v }) } catch (e) {}
  return o
}

// 拒绝明显越权的系统调用（正常落雪协议音源只需要 lx 接口，不会访问文件/进程/模块加载）
const UNSAFE_SCRIPT_RE = /\brequire\s*\(|\bprocess\s*\.|\bchild_process\b|node:fs|node:child_process|\bimport\s*\(/
function checkSourceCode(code) {
  const src = String(code || '')
  if (!src.trim()) throw new Error('音源代码为空')
  if (Buffer.byteLength(src, 'utf8') > MAX_SCRIPT_BYTES) throw new Error('音源脚本过大（上限 1.5MB）')
  if (UNSAFE_SCRIPT_RE.test(src)) throw new Error('音源脚本包含被禁止的系统调用')
  return src
}
function loadSourceCode(id, code, label, builtin) {
  code = checkSourceCode(code)
  const handlers = {}
  let inited = null
  const lxUtils = {
    buffer: {
      from: (s, enc) => Buffer.isBuffer(s) ? s : Buffer.from(String(s), enc || 'utf8'),
      bufToString: (b, enc) => Buffer.isBuffer(b) ? b.toString(enc || 'utf8') : Buffer.from(String(b)).toString(enc || 'utf8')
    },
    crypto: {
      md5: (s) => nodeCrypto.createHash('md5').update(String(s)).digest('hex'),
      sha1: (s) => nodeCrypto.createHash('sha1').update(String(s)).digest('hex'),
      randomBytes: (n) => nodeCrypto.randomBytes(Number(n) || 16).toString('hex'),
      aesEncrypt: (buf, mode, key, iv) => {
        const b = Buffer.isBuffer(buf) ? buf : Buffer.from(String(buf), 'utf8')
        const k = Buffer.isBuffer(key) ? key : Buffer.from(String(key))
        const ecb = String(mode || '').toLowerCase() === 'ecb'
        const c = nodeCrypto.createCipheriv('aes-' + (k.length * 8) + '-' + (ecb ? 'ecb' : 'cbc'), k, ecb ? null : (Buffer.isBuffer(iv) ? iv : Buffer.from(String(iv || ''))))
        c.setAutoPadding(true)
        return Buffer.concat([c.update(b), c.final()])
      },
      aesDecrypt: (buf, mode, key, iv) => {
        const b = Buffer.isBuffer(buf) ? buf : Buffer.from(String(buf), 'binary')
        const k = Buffer.isBuffer(key) ? key : Buffer.from(String(key))
        const ecb = String(mode || '').toLowerCase() === 'ecb'
        const d = nodeCrypto.createDecipheriv('aes-' + (k.length * 8) + '-' + (ecb ? 'ecb' : 'cbc'), k, ecb ? null : (Buffer.isBuffer(iv) ? iv : Buffer.from(String(iv || ''))))
        d.setAutoPadding(true)
        return Buffer.concat([d.update(b), d.final()])
      }
    },
    zlib: {
      inflate: (buf) => new Promise((res, rej) => nodeZlib.inflate(Buffer.isBuffer(buf) ? buf : Buffer.from(buf), (e, r) => e ? rej(e) : res(r))),
      deflate: (buf) => new Promise((res, rej) => nodeZlib.deflate(Buffer.isBuffer(buf) ? buf : Buffer.from(buf), (e, r) => e ? rej(e) : res(r)))
    }
  }
  const sandbox = {
    console: { log: () => {}, warn: () => {}, error: () => {}, info: () => {}, debug: () => {} },
    setTimeout, clearTimeout, setInterval, clearInterval, setImmediate, queueMicrotask,
    URL, URLSearchParams, encodeURIComponent, decodeURIComponent, encodeURI, decodeURI,
    JSON, Math, Date, RegExp, Promise, Buffer, String, Number, Boolean, Array, Object, Error, TypeError, parseInt, parseFloat, isNaN, isFinite,
    TextEncoder, TextDecoder,
    btoa: (s) => Buffer.from(String(s), 'binary').toString('base64'),
    atob: (s) => Buffer.from(String(s), 'base64').toString('binary'),
    crypto: globalThis.crypto
  }
  sandbox.globalThis = sandbox
  sandbox.lx = {
    EVENT_NAMES: { request: 'request', inited: 'inited' },
    request(url, options, cb) {
      if (typeof options === 'function') { cb = options; options = {} }
      const o = options || {}
      // 回调由第三方脚本提供，内部抛错不能让它变成未处理拒绝（Node 18 会直接杀掉整个服务）
      const safeCb = (err, resp) => { if (typeof cb === 'function') { try { cb(err, resp) } catch (e) { console.error('[自定义源回调异常]', (e && e.message) || e) } } }
      assertPublicUrl(url).then(safeUrl => fetchText(safeUrl, {
        method: o.method || (o.body ? 'POST' : 'GET'),
        headers: o.headers || {},
        body: typeof o.body === 'string' ? o.body : (o.body != null ? JSON.stringify(o.body) : undefined),
        timeout: Math.min(Number(o.timeout) || 10000, 30000),
        mobile: !!o.mobile,
        maxBytes: 8 * 1024 * 1024
      })).then(
        r => safeCb(null, { statusCode: r.status, headers: headersToObject(r.headers), body: r.text(), url: r.url || url }),
        e => safeCb(e)
      )
    },
    on(ev, fn) { (handlers[ev] = handlers[ev] || []).push(fn) },
    send(ev, payload) { if (ev === 'inited') inited = payload },
    utils: lxUtils, env: 'desktop', version: '2.0.0',
    // 部分脚本会校验脚本原文完整性（如墨澜聚合），把原文喂给它
    currentScriptInfo: { name: label || '', rawScript: code }
  }
  // 禁用 eval / new Function / WebAssembly 编译，降低脚本逃逸风险
  vm.createContext(sandbox, { codeGeneration: { strings: false, wasm: false } })
  vm.runInContext(code, sandbox, { timeout: 8000 })
  const meta = headerMeta(code)
  const rec = {
    id, code, label: label || id, builtin: !!builtin,
    name: (inited && inited.name) || meta.name || label || id,
    version: (inited && inited.version) || meta.version || '',
    platforms: (inited && inited.sources && Object.keys(inited.sources)) || [],
    handler: (handlers.request || [])[0] || null
  }
  sourceStore.set(id, rec)
  return rec
}

function loadPersistedSources() {
  const savedEnabled = {}
  try {
    if (fs.existsSync(SOURCES_FILE)) {
      const arr = JSON.parse(fs.readFileSync(SOURCES_FILE, 'utf8'))
      arr.forEach(s => {
        if (s.builtin) { if (!COMPLIANCE_MODE) savedEnabled[s.id] = s.enabled !== false; return }
        try { const r = loadSourceCode(s.id, s.code, s.label); r.enabled = s.enabled !== false }
        catch (e) { console.error('加载自定义源失败', s.id, e.message) }
      })
    }
  } catch (e) { console.error('读取自定义源配置失败', e.message) }
  // 内置随包音源（脚本位于 web/sources/，桌面/安卓共用）；合规模式下不加载
  if (!COMPLIANCE_MODE) {
    for (const b of BUNDLED_SOURCES) {
      try {
        const f = path.join(BUNDLED_SRC_DIR, b.file)
        if (!fs.existsSync(f)) continue
        const r = loadSourceCode(b.id, fs.readFileSync(f, 'utf8'), b.label, true)
        r.enabled = savedEnabled[b.id] !== false
      } catch (e) { console.error('加载内置音源失败', b.id, e.message) }
    }
  }
  console.log('已加载自定义音源', sourceStore.size, '个')
}
function persistSources() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true })
    const arr = [...sourceStore.values()].map(s => s.builtin
      ? { id: s.id, builtin: true, enabled: s.enabled !== false }
      : { id: s.id, code: s.code, label: s.label, enabled: s.enabled !== false })
    fs.writeFileSync(SOURCES_FILE, JSON.stringify(arr))
  } catch (e) { console.error('保存自定义源失败', e.message) }
}

// 平台标识 → 落雪音源平台（QQ 在落雪协议里是 tx；汽水/喜马拉雅无对应平台，置空 id 让脚本按歌名+歌手检索）
const LX_PLATFORM = { qq: 'tx', tx: 'tx', wy: 'wy', kw: 'kw', kg: 'kg', mg: 'mg' }
function buildLxRequest(song, quality, platform) {
  const raw = String(platform || 'wy').toLowerCase()
  const p = LX_PLATFORM[raw] || 'wy'
  const keepId = !!LX_PLATFORM[raw]
  const id = keepId ? String(song.id || '') : ''
  const dur = Number(song.duration) || 0
  const mi = {
    id, songmid: id, songId: id,
    name: song.name || '', singer: song.artists || '', artists: song.artists || '',
    albumName: song.album || '', album: song.album || '',
    interval: dur, duration: dur, source: p
  }
  return { action: 'musicUrl', source: p, info: { type: quality, musicInfo: mi } }
}

async function callCustomSources(song, quality, platform, exclude, use) {
  const tasks = []
  for (const s of sourceStore.values()) {
    if (s.enabled === false || !s.handler) continue
    // use 为已启用的音源集合（元素形如 qq / wy / custom:<id>）；未传则不限制
    if (use && !use.has('custom:' + s.id)) continue
    if (exclude && exclude.has('自定义源·' + s.name)) continue
    const req = buildLxRequest(song, quality, platform)
    const task = Promise.resolve()
      .then(() => s.handler(req))
      .then(v => {
        const url = typeof v === 'string' ? v : (v && (v.url || v.data && v.data.url))
        if (!url || !/^https?:\/\//i.test(String(url))) throw new Error('无有效链接')
        return { url: String(url), quality, source: '自定义源·' + s.name }
      })
    tasks.push(Promise.race([task, new Promise((_, rej) => setTimeout(() => rej(new Error('超时')), 12000))]))
  }
  if (!tasks.length) return null
  try { return await Promise.any(tasks) } catch (e) { return null }
}

// 统一解析：按已启用音源（use）选择内置源 + 自定义源
// forceRefresh=true 时跳过缓存（用于下载遇到过期直链时重试）
// excludeList: 已失败/卡顿的音源名称列表，用于「换源重试」（跳过这些源，尝试下一个）
// useList: 前端启用的音源标识列表（qq / wy / custom:<id>）；为空表示不限制
async function resolveUrl(song, quality, platform, forceRefresh, excludeList, useList) {
  const exclude = new Set((excludeList || []).map(x => String(x || '').trim()).filter(Boolean))
  const useRaw = (useList || []).map(x => String(x || '').trim()).filter(Boolean)
  const use = useRaw.length ? new Set(useRaw) : null
  const useKey = use ? [...use].sort().join(',') : '*'
  const ck = [song.id, song.name, song.artists, quality, useKey].join('|')
  if (!forceRefresh) {
    const hit = cacheGet(ck)
    if (hit && hit.url && !exclude.has(hit.source)) return hit
  }
  const q = String(quality || 'flac').toLowerCase()
  const chain = []
  const isQQ = platform === 'qq' || (!/^\d+$/.test(String(song.id || '')) && /^[0-9A-Za-z]{10,}$/.test(String(song.id || '')))
  if (!COMPLIANCE_MODE) {
    if ((!use || use.has('qq')) && isQQ) chain.push(() => qqOfficial(song))
    if (!use || use.has('wy')) chain.push(() => suyin163(song, platform))
    if (!use || use.has('kw')) chain.push(() => suyinKuwo(song, q))
  }
  for (const fn of chain) {
    try {
      const r = await fn()
      if (r && r.url) {
        if (exclude.has(r.source)) continue
        cacheSet(ck, r); return r
      }
    } catch (e) { /* 下一个源 */ }
  }
  if (!use || [...use].some(x => x.startsWith('custom:'))) {
    const custom = await callCustomSources(song, q, platform, exclude, use)
    if (custom) { cacheSet(ck, custom); return custom }
  }
  if (COMPLIANCE_MODE) {
    if (use && [...use].some(x => ['qq', 'wy', 'kw'].includes(x))) throw new Error('合规模式已关闭内置音源，仅支持自行导入并启用的合法音源')
    const hasCustom = use ? [...use].some(x => x.startsWith('custom:')) : [...sourceStore.values()].some(s => s.enabled !== false)
    if (hasCustom) throw new Error('已启用的自定义音源均无法解析该歌曲')
    throw new Error('未启用任何音源：合规模式已关闭内置音源，请在「音源管理」导入并启用合法音源')
  }
  if (use) {
    const names = []
    if (use.has('qq') && (platform === 'qq' || isQQ)) names.push('QQ官方')
    if (use.has('wy')) names.push('网易音乐')
    if (use.has('kw')) names.push('溯音酷我')
    if ([...use].some(x => x.startsWith('custom:'))) names.push('自定义音源')
    throw new Error('已启用的音源（' + (names.join(' / ') || '无') + '）均无法解析该歌曲')
  }
  throw new Error('没有可用的音源（已尝试全部音源）')
}

// ---------------- 路由 ----------------
const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') return send(res, 204, '')
  const u = new URL(req.url, 'http://localhost')
  const p = u.pathname
  const q = u.searchParams

  try {
    if (p === '/api/health') return ok(res, { status: 'ok', version: '3.5.0', time: Date.now(), customSources: sourceStore.size, complianceMode: COMPLIANCE_MODE })

    if (p === '/api/speaker/discover') {
      const list = await speaker.discover()
      const out = []
      for (const d of list) { try { out.push(await speaker.describe(d.location)) } catch {} }
      return ok(res, out.filter(d => d.controlUrl))
    }
    if (p === '/api/speaker/play') {
      const c = q.get('control'), url = q.get('url')
      if (!c || !url) return fail(res, 400, '缺少 control 或 url')
      await speaker.play(c, url, q.get('title') || '')
      return ok(res, { playing: true })
    }
    if (p === '/api/speaker/pause') { await speaker.pause(q.get('control')); return ok(res, { paused: true }) }
    if (p === '/api/speaker/stop') { await speaker.stop(q.get('control')); return ok(res, { stopped: true }) }
    if (p === '/api/speaker/resume') { await speaker.resume(q.get('control')); return ok(res, { playing: true }) }

    if (p === '/api/share') return ok(res, await parseShare(q.get('url') || q.get('text')))

    if (p === '/api/playlist') {
      let platform = q.get('platform'), id = q.get('id')
      if (!platform || !id) {
        const info = await parseShare(q.get('url') || q.get('text'))
        platform = info.platform; id = info.id
      }
      let data
      if (platform === 'wy') data = await wyPlaylist(id)
      else if (platform === 'qq') data = await qqPlaylist(id)
      else if (platform === 'ximalaya') data = await ximalayaPlaylist(id)
      else if (platform === 'qishui') data = await qishuiPlaylist(id, q.get('url'))
      else throw new Error('暂不支持的歌单平台: ' + platform)
      return ok(res, data)
    }

    if (p === '/api/search') {
      const keyword = q.get('q') || q.get('keyword')
      if (!keyword) throw new Error('缺少搜索关键词')
      const type = q.get('type') || 'song'
      if (type === 'playlist') return ok(res, await allPlaylistSearch(keyword, q.get('limit'), q.get('platform')))
      return ok(res, await allSearch(keyword, q.get('limit'), q.get('platform')))
    }

    if (p === '/api/toplist') return ok(res, await wyToplist())
    if (p === '/api/categories') return ok(res, PLAYLIST_CATS)
    if (p === '/api/playlists') {
      const pf = q.get('platform') || 'wy'
      const cat = q.get('cat'), order = q.get('order'), limit = q.get('limit'), offset = q.get('offset')
      if (pf === 'qq') return ok(res, await qqPlaylists(order, limit, offset))
      if (pf === 'qishui') return ok(res, await qishuiPlaylists(order, limit, offset))
      return ok(res, await wyPlaylists(cat, order, limit, offset))
    }

    if (p === '/api/url') {
      const song = { id: q.get('id') || '', name: q.get('name') || '', artists: q.get('artists') || q.get('artist') || '', album: q.get('album') || '', duration: Number(q.get('duration')) || 0 }
      if (!song.name) throw new Error('缺少歌曲名')
      const ex = String(q.get('exclude') || '').split(',').map(s => s.trim()).filter(Boolean)
      const use = String(q.get('use') || '').split(',').map(s => s.trim()).filter(Boolean)
      return ok(res, await resolveUrl(song, q.get('quality') || 'flac', q.get('platform') || 'wy', q.get('refresh') === '1', ex, use))
    }

    if (p === '/api/lyric') {
      const song = { id: q.get('id') || '', name: q.get('name') || '', artists: q.get('artists') || q.get('artist') || '', platform: q.get('platform') || 'wy', duration: Number(q.get('duration')) || 0 }
      if (!song.name && !song.id) throw new Error('缺少歌曲信息')
      return ok(res, await getLyric(song))
    }

    // ---------- 自定义音源管理 ----------
    if (p === '/api/source/fetch') {
      const target = await assertPublicUrl(q.get('url'))
      const r = await fetchText(target, { timeout: 15000, maxBytes: MAX_SCRIPT_BYTES })
      return ok(res, { code: r.status, url: r.url, text: r.text() })
    }
    if (p === '/api/source/list') {
      return ok(res, [...sourceStore.values()].map(s => ({ id: s.id, name: s.name, version: s.version, platforms: s.platforms, builtin: !!s.builtin, enabled: s.enabled !== false })))
    }
    if (p === '/api/source/register' && req.method === 'POST') {
      const body = JSON.parse(await readBody(req))
      if (!body.code || !String(body.code).trim()) throw new Error('音源代码为空')
      const customCount = [...sourceStore.values()].filter(x => !x.builtin).length
      if (customCount >= 30) throw new Error('自定义音源数量已达上限（30 个）')
      const id = String(body.id || ('custom_' + Date.now()))
      const rec = loadSourceCode(id, body.code, body.label || body.name || id)
      rec.enabled = body.enabled !== false
      // 同名音源重复导入时替换旧记录，避免列表里堆叠重复项
      for (const [k, v] of [...sourceStore.entries()]) {
        if (k !== rec.id && !v.builtin && v.name === rec.name) sourceStore.delete(k)
      }
      persistSources()
      return ok(res, { id: rec.id, name: rec.name, version: rec.version, platforms: rec.platforms, enabled: rec.enabled })
    }
    if (p === '/api/source/toggle' && req.method === 'POST') {
      const body = JSON.parse(await readBody(req, 16 * 1024))
      const rec = sourceStore.get(String(body.id))
      if (!rec) throw new Error('音源不存在')
      rec.enabled = body.enabled !== false
      persistSources()
      return ok(res, { id: rec.id, enabled: rec.enabled })
    }
    if (p === '/api/source/remove' && req.method === 'POST') {
      const body = JSON.parse(await readBody(req, 16 * 1024))
      const rec = sourceStore.get(String(body.id))
      if (rec && rec.builtin) throw new Error('内置音源不可删除，可关闭启用')
      sourceStore.delete(String(body.id)); persistSources()
      return ok(res, { removed: true })
    }

    // 图片代理（解决封面跨域）
    if (p === '/api/img') {
      const target = await assertPublicUrl(q.get('url'))
      const r = await fetchText(target, { timeout: 10000, maxBytes: 6 * 1024 * 1024 })
      res.writeHead(200, {
        'Content-Type': r.headers.get('content-type') || 'image/jpeg',
        'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'public, max-age=86400'
      })
      return res.end(r.buffer())
    }

    // 下载代理（浏览器模式兜底；桌面端用 IPC 直接写文件）
    if (p === '/api/download') {
      const song = { id: q.get('id') || '', name: q.get('name') || '', artists: q.get('artists') || q.get('artist') || '', album: q.get('album') || '', duration: Number(q.get('duration')) || 0 }
      if (!song.name) throw new Error('缺少歌曲名')
      const quality = q.get('quality') || '128k'
      const platform = q.get('platform') || 'wy'
      const use = String(q.get('use') || '').split(',').map(s => s.trim()).filter(Boolean)
      let r = await resolveUrl(song, quality, platform, false, [], use)
      let ar = await fetchText(r.url, { timeout: 30000 })
      let buf = ar.buffer()
      // 直链过期（410/空内容）→ 强制刷新重解析一次
      if (ar.status >= 400 || buf.length < 1024) {
        r = await resolveUrl(song, quality, platform, true, [], use)
        ar = await fetchText(r.url, { timeout: 30000 })
        buf = ar.buffer()
      }
      const safe = String(song.name).replace(/[\\/:*?"<>|]/g, '_')
      const ext = /flac/i.test(r.quality) ? '.flac' : '.mp3'
      res.writeHead(200, {
        'Content-Type': ar.headers.get('content-type') || 'audio/mpeg',
        'Content-Disposition': "attachment; filename*=UTF-8''" + encodeURIComponent(safe + ext),
        'Content-Length': buf.length
      })
      return res.end(buf)
    }

    // 静态前端
    const webDir = path.join(__dirname, '..', 'web')
    let rel = p === '/' ? '/index.html' : p
    rel = decodeURIComponent(rel).replace(/^\/+/, '')
    const safePath = path.normalize(rel).replace(/^(\.\.[/\\])+/, '')
    const file = path.join(webDir, safePath)
    if ((file === webDir || file.startsWith(webDir + path.sep)) && fs.existsSync(file) && fs.statSync(file).isFile()) {
      const ext = path.extname(file).toLowerCase()
      const types = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8',
        '.js': 'application/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8',
        '.png': 'image/png', '.jpg': 'image/jpeg', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' }
      res.writeHead(200, { 'Content-Type': types[ext] || 'application/octet-stream' })
      return res.end(fs.readFileSync(file))
    }
    if (p === '/') return send(res, '星河音乐服务已启动', 'text/plain')
    fail(res, '未知接口: ' + p, 404)
  } catch (e) {
    fail(res, e.message || String(e))
  }
})

loadPersistedSources()
server.listen(PORT, HOST, () => {
  console.log(`星河音乐代理服务已启动: http://${HOST}:${PORT}`)
  console.log(`健康检查: http://127.0.0.1:${PORT}/api/health`)
})
