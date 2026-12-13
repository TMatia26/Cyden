import https from 'node:https'

function decode(data) {
  if (typeof data !== 'string' || /[\x00-\x1f\\]/.test(data)) throw Error()
  if (!data.startsWith('"')) return data
  if (!/^"[^"]*"(?: +"[^"]*")*$/.test(data)) throw Error()
  return data.slice(1,-1).replace(/" +"/g,'')
}

export function parse(body, name) {
  const {Status, TC, Answer = [], Question} = JSON.parse(body)
  if (TC !== false || ![0,3].includes(Status) || !Array.isArray(Answer) ||
      Question?.[0]?.type !== 16 || Question[0].name.toLowerCase().replace(/\.$/,'') !== name) throw Error()
  return Answer.map(row => {
    if (Status !== 0 || row.type !== 16 || row.name.toLowerCase().replace(/\.$/,'') !== name) throw Error()
    return decode(row.data)
  })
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
