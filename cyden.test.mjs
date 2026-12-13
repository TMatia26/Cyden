import test from 'node:test'
import assert from 'node:assert/strict'
import {EventEmitter} from 'node:events'
import {Readable} from 'node:stream'
import {normalize,check} from './assess.mjs'
import {parse,lookup} from './dns.mjs'
import {createServer} from './server.mjs'

const domain = 'example.com'
const mock = (spf,dmarc) => check(domain, async name => name === domain ? spf : dmarc)
test('domain normalization and rejection',()=>{
  assert.equal(normalize(' ExAmple.COM. '),domain)
  for (const value of [null,{},'localhost','a.local','127.0.0.1','[::1]','a.com:80','https://a.com','a..com','@a.com','-a.com','a.com\n','a'.repeat(64)+'.com','<script>.com'])
    assert.equal(normalize(value),null)
})
test('published policies and evidence', async ()=>{
  const [a,b] = await mock(['other','v=spf1 include:example.org -all'],['v=DMARC1; p=reject;'])
  assert.match(a.meaning,/fail/)
  assert.match(b.meaning,/reject/)
  for(const f of [a,b]) assert.ok(f.action && f.evidence && f.limits && Date.parse(f.time))
})
test('missing and malformed records', async ()=>{
  for (const term of ['ip4:999.1.1.1','ip6:2001:db8::1/129','ip4:192.0.2.1/33']) {
    assert.equal((await mock(['v=spf1 '+term+' -all'],[]))[0].status,'Review syntax')
  }
  for(const f of await mock([],['other'])) assert.equal(f.status,'No direct record')
  for(const f of await mock(['v=spf1 nonsense'],['v=DMARC1; p=reject; p=none'])) assert.equal(f.status,'Review syntax')
})
test('unrestricted, monitoring and duplicate records', async ()=>{
  const statuses = async (...args) => (await mock(...args)).map(f=>f.status)
  assert.deepEqual(await statuses(['v=spf1 +all'],['v=DMARC1; p=none']),['Potential risk','Monitoring only'])
  assert.deepEqual(await statuses(['v=spf1','v=spf1'],['v=DMARC1; p=oops']),['Multiple records','Review syntax'])
})
const packet = {Status:0,TC:false,Question:[{name:domain+'.',type:16}]}
test('resolver parsing, truncation and errors',()=>{
  const read = fields => parse(JSON.stringify({...packet,...fields}),domain)
  assert.deepEqual(read({Answer:[{name:domain,type:16,data:'"v=spf1 " "-all"'}]}),['v=spf1 -all'])
  assert.deepEqual(read({Status:3}),[])
  for(const bad of [{TC:true},{Status:2},{Answer:[{type:5}]}]) assert.throws(()=>read(bad))
})
test('timeout destroys transport and preserves independent finding', async ()=>{
  let closed = false
  const get = () => Object.assign(new EventEmitter(),{destroy(){closed=true}})
  const [a,b] = await check(domain,name=> name === domain ? lookup(name,get,5) : [])
  assert.ok(closed)
  assert.match(a.evidence,/timed out/)
  assert.equal(a.status,'Unknown')
  assert.equal(b.status,'No direct record')
})
test('redirect and oversized DNS responses rejected', async ()=>{
  for(const statusCode of [302,200]) {
    await assert.rejects(lookup(domain,(url,opts,callback)=>{
      assert.equal(url.origin,'https://dns.google')
      const req = new EventEmitter()
      const response = Object.assign(Readable.from([Buffer.alloc(65537)]),{statusCode})
      response.on('close',()=>req.emit('close'))
      callback(response)
      return req
    }))
  }
})
test('local startup, static assets, input controls and rate limit',async t=>{
  const names = []
  const server = createServer(async name=>{ names.push(name); return [] })
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve))
  t.after(()=>server.close())
  const base = 'http://127.0.0.1:'+server.address().port
  for(const path of ['/','/style.css','/app.js']) assert.equal((await fetch(base+path)).status,200)
  const page = await (await fetch(base)).text()
  assert.match(page,/Google Public DNS to retrieve publicly available SPF and DMARC records/)
  assert.doesNotMatch(page,/type="checkbox"|name="authorized"/)
  const post = (value=domain,origin=base)=>fetch(base+'/api/check',{
    method:'POST',headers:{'Content-Type':'application/json',origin},body:JSON.stringify({domain:value})
  })
  assert.equal((await post('127.0.0.1')).status,400)
  assert.equal((await post(domain,'https://example.org')).status,403)
  assert.equal((await post('a'.repeat(1025))).status,413)
  assert.deepEqual(names,[])
  assert.equal((await post()).status,200)
  assert.deepEqual(names,[domain,'_dmarc.'+domain])
  for(let i=1;i<10;i++) assert.equal((await (await post()).json()).findings.length,2)
  assert.equal((await post()).status,429)
})
