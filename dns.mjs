import https from 'node:https'

function decode(data) {
  if (typeof data !== 'string' || /[\x00-\x1f\\\ufffd]/.test(data)) throw Error()
  if (!data.includes('"')) return data
  if (!/^"[^"]*"(?: +"[^"]*")*$/.test(data)) throw Error()
  return data.slice(1,-1).replace(/" +"/g,'')
}

function owner(value) {
  return value.toLowerCase().replace(/\.$/,'')
}

// Accept a negative only with an enclosing zone's SOA, not an empty reply alone.
function supportsNegative(authority, name) {
  const [soa] = authority
  if (authority.length !== 1 || soa.type !== 6 || typeof soa.data !== 'string') return false
  const zone = owner(soa.name)
  if (!zone || (zone !== name && !name.endsWith('.' + zone))) return false
  const fields = soa.data.trim().split(/\s+/)
  return fields.length === 7 && fields.slice(0,2).every(s => /^[\w-]+(?:\.[\w-]+)*\.?$/.test(s)) &&
    fields.slice(2).every(s => /^\d{1,10}$/.test(s) && Number(s) <= 4294967295)
}

export function parse(body, name) {
  const {Status, TC, Answer = [], Question, Authority = []} = JSON.parse(body)
  if (TC !== false || ![0,3].includes(Status) || !Array.isArray(Answer) ||
      !Array.isArray(Authority) || !Array.isArray(Question) || Question.length !== 1 ||
      Question[0].type !== 16 || owner(Question[0].name) !== name) throw Error()
  if (!Answer.length) {
    if (!supportsNegative(Authority,name)) throw Error()
    return {kind:Status === 3 ? 'NXDOMAIN' : 'NODATA', records:[]}
  }
  if (Status !== 0) throw Error()
  if (Authority.some(row => row.type === 6 || typeof row.data !== 'string' ||
      typeof row.name !== 'string' || !Number.isInteger(row.type))) throw Error()
  const records = Answer.map(row => {
    if (row.type !== 16 || owner(row.name) !== name) throw Error()
    return decode(row.data)
  })
  return {kind:'TXT', records}
}

export function lookup(name, get = https.get, timeout = 4500) {
  return new Promise((resolve,reject) => {
    const url = new URL('https://dns.google/resolve')
    url.searchParams.set('name', name + '.')
    url.searchParams.set('type','TXT')
    const request = get(url, {agent:false}, response => {
      response.on('error',reject)
      if (response.statusCode !== 200) {
        response.destroy()
        return reject(Error())
      }
      let bytes = 0
      const chunks = []
      response.on('data', chunk => {
        bytes += chunk.length
        if (bytes > 65536) {
          response.destroy()
          reject(Error())
        } else chunks.push(chunk)
      })
      response.on('end', () => {
        try { resolve(parse(Buffer.concat(chunks).toString(),name)) }
        catch (error) { reject(error) }
      })
    })
    const timer = setTimeout(() => {
      const error = new DOMException('Timeout','TimeoutError')
      reject(error)
      request.destroy()
    },timeout)
    request.on('error',reject)
    request.on('close',() => clearTimeout(timer))
  })
}
