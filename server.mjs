import http from 'node:http'
import {isIP} from 'node:net'
import {readFileSync} from 'node:fs'
import {check, normalize} from './assess.mjs'
import {lookup} from './dns.mjs'

const assets = new Map(['index.html','style.css','app.js'].map((file,i) => [
  i ? '/' + file : '/', [readFileSync(new URL(file, import.meta.url)), ['text/html','text/css','text/javascript'][i]]
]))

export function configuration(env) {
  if (env.CYDEN_RENDER_FREE !== 'true') return {address:'127.0.0.1',port:3000}
  const {RENDER_EXTERNAL_HOSTNAME:host, PORT:port} = env
  if (env.RENDER !== 'true' || env.RENDER_SERVICE_TYPE !== 'web' ||
      !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.onrender\.com$/.test(host) ||
      !/^[1-9]\d{0,4}$/.test(port) || Number(port) > 65535) {
    throw Error('Invalid Render Free web service configuration')
  }
  return {address:'0.0.0.0',port:Number(port),host}
}

export function createServer(resolve = lookup, publicHost) {
  const publicHosts = new Set()
  if (publicHost) publicHosts.add(publicHost)
  // Only the production service owns this alias. Render redirects www upstream.
  if (publicHost === 'cyden.onrender.com') publicHosts.add('cydensecurity.net')
  const recent = new Set()
  const server = http.createServer({maxHeaderSize:8192,requestTimeout:6000,headersTimeout:5000,connectionsCheckingInterval:1000}, async (req,res) => {
    const send = (code,body='',mime='text/plain') => {
      res.writeHead(code, {
        'Content-Type':mime+'; charset=utf-8','Cache-Control':'no-store',
        'Content-Security-Policy':"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'",
        'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer',Connection:'close'
      })
      res.end(body)
    }
    const host = req.headers.host
    if (req.headersDistinct.host?.length !== 1) return send(403)
    if (publicHost ? !publicHosts.has(host) : host !== '127.0.0.1:' + req.socket.localPort) return send(403)
    const expected = (publicHost ? 'https://' : 'http://') + host
    const origin = req.headers.origin
    if (origin !== undefined && origin !== expected) return send(403)
    if (req.method === 'GET' && assets.has(req.url)) return send(200,...assets.get(req.url))
    if (req.method !== 'POST' || req.url !== '/api/check') return send(404)
    // Only Render Free's public edge may supply this address. TLS ends at Render.
    const client = publicHost ? req.headers['cf-connecting-ip'] : undefined
    if (publicHost && (origin !== expected || !isIP(client) || client.includes('%'))) return send(403)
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
    if (recent.size >= 10 || (publicHost && [...recent].filter(entry => entry.client === client).length >= 3)) return send(429)
    const entry = {client}
    recent.add(entry)
    setTimeout(() => recent.delete(entry),60000).unref()
    send(200,JSON.stringify({domain,findings:await check(domain,resolve)}),'application/json')
  })
  server.maxConnections = 32
  server.setTimeout(10000)
  return server
}

if (import.meta.main) {
  const {address,port,host} = configuration(process.env)
  createServer(lookup,host).listen(port,address,() => console.log('Cyden listening on port ' + port))
}
