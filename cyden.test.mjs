import test from 'node:test'
import assert from 'node:assert/strict'
import {EventEmitter} from 'node:events'
import {Readable} from 'node:stream'
import {normalize,check} from './assess.mjs'
import {parse,lookup} from './dns.mjs'
import {request} from 'node:http'
import {configuration,createServer} from './server.mjs'

const domain = 'example.com'
const host = 'cyden.onrender.com'
const primary = {host:'cydensecurity.net',origin:'https://cydensecurity.net'}
const render = {CYDEN_RENDER_FREE:'true',RENDER:'true',RENDER_SERVICE_TYPE:'web',RENDER_EXTERNAL_HOSTNAME:host,PORT:'10000'}

test('only explicit Render Free mode binds publicly with valid settings',()=>{
  assert.deepEqual(configuration({...render,CYDEN_RENDER_FREE:undefined}),{address:'127.0.0.1',port:3000})
  assert.deepEqual(configuration(render),{address:'0.0.0.0',port:10000,host})
  for (const PORT of [undefined,'0','65536','3000foo','-1']) assert.throws(()=>configuration({...render,PORT}))
  for (const RENDER_EXTERNAL_HOSTNAME of [undefined,'localhost',host+'.example.com','https://'+host,'*.onrender.com'])
    assert.throws(()=>configuration({...render,RENDER_EXTERNAL_HOSTNAME}))
  assert.throws(()=>configuration({...render,RENDER:'false'}))
  assert.throws(()=>configuration({...render,RENDER_SERVICE_TYPE:'pserv'}))
})

test('only production serves the primary domain and www stays upstream',async t=>{
  for (const assigned of [undefined,'cyden-test.onrender.com',host]) {
    const server = createServer(assert.fail,assigned)
    await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve))
    t.after(()=>server.close())
    const get = name=>new Promise((resolve,reject)=>{
      const req = request({hostname:'127.0.0.1',port:server.address().port,headers:{host:name}},res=>{
        res.resume()
        resolve(res.statusCode)
      })
      req.on('error',reject)
      req.end()
    })
    if (assigned) assert.equal(await get(assigned),200)
    assert.equal(await get(primary.host),assigned === host ? 200 : 403)
    assert.equal(await get('www.'+primary.host),403)
  }
})

test('public checks require matching HTTPS origin and edge IP, sharing quotas across hosts',async t=>{
  let calls = 0
  const server = createServer(async name=>{ calls++; return answer(name,[]) },host)
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve))
  t.after(()=>server.close())
  const ip = 'cf-connecting-ip'
  const post = (changes={})=>new Promise((resolve,reject)=>{
    const headers = {host,origin:'https://'+host,[ip]:'192.0.2.1','content-type':'application/json',...changes}
    for (const key in headers) if (headers[key] === undefined) delete headers[key]
    const req = request({hostname:'127.0.0.1',port:server.address().port,path:'/api/check',method:'POST',headers},res=>{
      res.resume()
      resolve(res.statusCode)
    })
    req.on('error',reject)
    req.end(JSON.stringify({domain}))
  })
  for (const changes of [{host:'example.com','x-forwarded-host':host},{origin:undefined},
    {host:primary.host},{origin:primary.origin},{...primary,origin:undefined},
    {...primary,[ip]:undefined},{...primary,origin:'http://'+primary.host},
    {host:primary.host+':443',origin:primary.origin+':443'},
    {host:primary.host+'.example.com',origin:primary.origin+'.example.com'},
    {origin:'http://'+host,'x-forwarded-proto':'https'},{origin:'https://example.com'},
    {[ip]:undefined,'x-forwarded-for':'192.0.2.1'},{[ip]:'invalid'},{[ip]:'192.0.2.1, 192.0.2.2'}])
    assert.equal(await post(changes),403)
  assert.equal(calls,0)
  t.mock.timers.enable({apis:['setTimeout']})
  assert.equal(await post(primary),200)
  for (let i=0;i<2;i++) assert.equal(await post(),200)
  assert.equal(await post(primary),429)
  assert.equal(await post({'x-forwarded-for':'192.0.2.2'}),429)
  for (let i=1;i<=7;i++) assert.equal(await post({[ip]:'2001:db8::'+i}),200)
  assert.equal(await post({...primary,[ip]:'192.0.2.99'}),429)
  assert.equal(calls,20)
  t.mock.timers.tick(60000)
  assert.equal(await post(),200)
})
const authority = [{name:domain+'.',type:6,TTL:300,data:'ns.example.com. hostmaster.example.com. 2026010100 7200 600 1209600 300'}]
const packet = name => ({Status:0,TC:false,Question:[{name:name+'.',type:16}]})
const response = (name,fields) => parse(JSON.stringify({...packet(name),...fields}),name)
function answer(name,records) {
  return response(name,records.length
    ? {Answer:records.map(data=>({name:name+'.',type:16,data}))}
    : {Authority:authority})
}
const mock = (spf,dmarc) => check(domain, name => answer(name,name === domain ? spf : dmarc))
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
test('joined TXT strings, multiple includes and unrelated records',async ()=>{
  const [spf,dmarc] = await mock(['other','"v=spf1 include:a.example.com " "include:b.example.com -all"'],['other'])
  assert.equal(spf.status,'Record observed')
  assert.equal(spf.evidence,'v=spf1 include:a.example.com include:b.example.com -all')
  assert.match(dmarc.evidence,/TXT records returned/)
})
test('leading whitespace remains visible and triggers specific SPF guidance',async ()=>{
  const raw = '  v=spf1 -all'
  const [spf] = await mock([raw],[])
  assert.equal(spf.evidence,raw)
  assert.equal(spf.status,'Review syntax')
  assert.match(spf.meaning,/leading whitespace/i)
})
test('reserved invalid suffix is rejected',()=>{
  assert.equal(normalize('Company.INVALID.'),null)
})
test('distinct duplicate policies are reported independently',async ()=>{
  for (const f of await mock(['v=spf1 -all','v=spf1 +all'],['v=DMARC1; p=none','v=DMARC1; p=reject']))
    assert.equal(f.status,'Multiple records')
})
test('incomplete SPF terms and malformed DMARC policies',async ()=>{
  for (const term of ['include:','redirect=']) assert.equal((await mock(['v=spf1 '+term],[]))[0].status,'Review syntax')
  for (const tags of ['rua=mailto:it@example.com','p=none; pct=101','p=none; broken'])
    assert.equal((await mock([],['v=DMARC1; '+tags]))[1].status,'Review syntax')
})
test('NOERROR with SOA and omitted Answer gives policy-specific guidance',async ()=>{
  const [spf,dmarc] = await mock([],[])
  for (const f of [spf,dmarc]) {
    assert.equal(f.status,'No direct record')
    assert.match(f.evidence,/NOERROR\/NODATA/)
  }
  assert.match(spf.action,/exact domain/)
  assert.doesNotMatch(spf.action,/parent|organizational/)
  assert.match(dmarc.action,/organizational-domain/)
})
test('NXDOMAIN at the submitted name calls for a DNS check',async ()=>{
  const [spf] = await check(domain,name=>response(name,{Status:3,Authority:authority}))
  assert.equal(spf.status,'Name not found')
  assert.match(spf.evidence,/NXDOMAIN/)
  assert.doesNotMatch(spf.action,/publish/)
})
test('NXDOMAIN for _dmarc is scoped to that name',async ()=>{
  const [spf,dmarc] = await check(domain,name=>name === domain ? answer(name,['v=spf1 -all']) : response(name,{Status:3,Authority:authority}))
  assert.equal(spf.status,'Record observed')
  assert.equal(dmarc.status,'No direct record')
  assert.equal(dmarc.evidence,'NXDOMAIN for _dmarc.example.com.')
  assert.match(dmarc.meaning,/may still apply/)
})

for (const [label,fields] of Object.entries({
  SERVFAIL:{Status:2}, REFUSED:{Status:5}, truncated:{TC:true,Authority:authority},
  'no negative evidence':{}, 'NXDOMAIN without SOA':{Status:3},
  'invalid SOA':{Authority:[{...authority[0],data:'broken'}]},
  'ambiguous authority':{Authority:[...authority,{}]},
  'malformed TXT quoting':{Answer:[{type:16,name:domain,data:'broken"'}]},
  'unrelated SOA':{Authority:[{...authority[0],name:'other.org.'}]},
  'missing question':{Question:undefined}, 'wrong question':{Question:[{name:'other.org',type:16}]},
  'invalid answer shape':{Answer:{}}, 'unexpected alias':{Answer:[{type:5}]},
  'non-string TXT':{Answer:[{type:16,name:domain,data:7}]},
  'contradictory NXDOMAIN':{Status:3,Authority:authority,Answer:[{name:domain,type:16,data:'other'}]}
})) test(label+' remains unknown',async ()=>{
  for (const f of await check(domain,name=>response(name,fields))) assert.equal(f.status,'Unknown')
})
test('malformed JSON and simultaneous timeouts remain unknown',async ()=>{
  for (const resolve of [name=>parse('{',name),name=>lookup(name,()=>Object.assign(new EventEmitter(),{destroy(){}}),5)])
    for (const f of await check(domain,resolve)) assert.equal(f.status,'Unknown')
})
test('timeout destroys transport and preserves independent finding', async ()=>{
  let closed = false
  const get = () => Object.assign(new EventEmitter(),{destroy(){closed=true}})
  const [a,b] = await check(domain,name=> name === domain ? lookup(name,get,5) : answer(name,[]))
  assert.ok(closed)
  assert.match(a.evidence,/timed out/)
  assert.equal(a.status,'Unknown')
  assert.equal(b.status,'No direct record')
})
test('redirect, HTTP errors and oversized DNS responses rejected', async ()=>{
  for(const statusCode of [302,429,500,200]) {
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
  const server = createServer(async name=>{ names.push(name); return answer(name,[]) })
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
