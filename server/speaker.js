'use strict'
/**
 * 小米音箱推送（DLNA/UPnP AVTransport）
 * 适配：原厂小爱音箱 DLNA 投送；xiaoai-patch 刷机后 UPnP 渲染器
 * 支持型号（xiaoai-patch）：LX06 / L06A / LX01 / L09A
 * 零第三方依赖，仅 Node 内置 dgram + fetch。
 */
const dgram = require('dgram')

const SSDP_ADDR = '239.255.255.250'
const SSDP_PORT = 1900

function discover(timeoutMs = 3000) {
  return new Promise((resolve) => {
    const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true })
    const found = new Map()
    const msg = Buffer.from(
      'M-SEARCH * HTTP/1.1\r\n' +
      `HOST: ${SSDP_ADDR}:${SSDP_PORT}\r\n` +
      'MAN: "ssdp:discover"\r\nMX: 2\r\n' +
      'ST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n')
    sock.on('message', (buf) => {
      const text = buf.toString()
      const loc = /LOCATION:\s*(\S+)/i.exec(text)
      if (loc) found.set(loc[1], { location: loc[1] })
    })
    sock.on('error', () => { try { sock.close() } catch {} resolve([...found.values()]) })
    sock.bind(() => { sock.send(msg, SSDP_PORT, SSDP_ADDR) })
    setTimeout(() => { try { sock.close() } catch {} resolve([...found.values()]) }, timeoutMs)
  })
}

async function describe(location) {
  const xml = await (await fetch(location)).text()
  const pick = (tag) => (new RegExp(`<${tag}>([^<]*)</${tag}>`).exec(xml) || [])[1] || ''
  const base = new URL(location)
  let control = ''
  for (const svc of xml.match(/<service>[\s\S]*?<\/service>/g) || []) {
    if (/AVTransport/.test(svc)) {
      control = (/<controlURL>([^<]*)<\/controlURL>/.exec(svc) || [])[1] || ''
    }
  }
  return {
    name: pick('friendlyName'), model: pick('modelName'),
    location, controlUrl: control ? new URL(control, base).href : '',
  }
}

async function soap(controlUrl, action, body) {
  const res = await fetch(controlUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'text/xml; charset="utf-8"',
      SOAPACTION: `"urn:schemas-upnp-org:service:AVTransport:1#${action}"`,
    },
    body: `<?xml version="1.0" encoding="utf-8"?>` +
      `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">` +
      `<s:Body><u:${action} xmlns:u="urn:schemas-upnp-org:service:AVTransport:1">${body}</u:${action}></s:Body></s:Envelope>`,
  })
  if (!res.ok) throw new Error(`音箱控制失败 HTTP ${res.status}`)
  return res.text()
}

const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')

async function play(controlUrl, url, title = '') {
  const meta = `<DIDL-Lite xmlns="urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:upnp="urn:schemas-upnp-org:metadata-1-0/upnp/">` +
    `<item id="0" parentID="-1" restricted="1"><dc:title>${esc(title)}</dc:title>` +
    `<upnp:class>object.item.audioItem.musicTrack</upnp:class>` +
    `<res protocolInfo="http-get:*:audio/mpeg:*">${esc(url)}</res></item></DIDL-Lite>`
  await soap(controlUrl, 'SetAVTransportURI',
    `<InstanceID>0</InstanceID><CurrentURI>${esc(url)}</CurrentURI><CurrentURIMetaData>${esc(meta)}</CurrentURIMetaData>`)
  return soap(controlUrl, 'Play', '<InstanceID>0</InstanceID><Speed>1</Speed>')
}

const pause = (c) => soap(c, 'Pause', '<InstanceID>0</InstanceID>')
const stop = (c) => soap(c, 'Stop', '<InstanceID>0</InstanceID>')
const resume = (c) => soap(c, 'Play', '<InstanceID>0</InstanceID><Speed>1</Speed>')

module.exports = { discover, describe, play, pause, stop, resume }
