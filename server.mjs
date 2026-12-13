import http from 'node:http'
import {readFileSync} from 'node:fs'
import {check, normalize} from './assess.mjs'
import {lookup} from './dns.mjs'

const assets = new Map(['index.html','style.css','app.js'].map((file,i) => [
  i ? '/' + file : '/', [readFileSync(new URL(file, import.meta.url)), ['text/html','text/css','text/javascript'][i]]
]))

export function createServer(resolve = lookup) {
  const recent = []
  const server = http.createServer({maxHeaderSize:8192,requestTimeout:6000,headersTimeout:5000,connectionsCheckingInterval:1000}, async (req,res) => {
    const send = (code,body='',mime='text/plain') => {
      res.writeHead(code, {
        'Content-Type':mime+'; charset=utf-8','Cache-Control':'no-store',
        'Content-Security-Policy':"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'",
        'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer',Connection:'close'
      })
      res.end(body)
    }
    const host = '127.0.0.1:' + req.socket.localPort
    if (req.headers.host !== host || (req.headers.origin && req.headers.origin !== 'http://' + host)) return send(403)
    if (req.method === 'GET' && assets.has(req.url)) return send(200,...assets.get(req.url))
    if (req.method !== 'POST' || req.url !== '/api/check') return send(404)
    if (req.headers['content-type'] !== 'application/json') return send(415)
    if (!(Number(req.headers['content-length']) <= 1024)) return send(413)
    let data
    try {
      let body = ''
      for await (const chunk of req) body += chunk.toString('utf8')
      data = JSON.parse(body)
    } catch { return send(400) }
    const domain = normalize(data?.domain)
    if (!domain) return send(400)
    const now = performance.now()
    while (recent.length && recent[0] <= now - 60000) recent.shift()
    if (recent.length >= 10) return send(429)
    recent.push(now)
    send(200,JSON.stringify({domain,findings:await check(domain,resolve)}),'application/json')
  })
  server.maxConnections = 32
  server.setTimeout(10000)
  return server
}

if (import.meta.main) createServer().listen(3000,'127.0.0.1',() => console.log('Cyden running at http://127.0.0.1:3000'))
