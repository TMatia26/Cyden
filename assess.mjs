import {isIP} from 'node:net'

export function normalize(input) {
  if (typeof input !== 'string' || /[^\x20-\x7e]/.test(input)) return null
  const name = input.trim().toLowerCase().replace(/\.$/, '')
  const labels = name.split('.')
  if (name.length > 246 || labels.length < 2 || !/^[a-z]{2,63}$/.test(labels.at(-1))) return null
  if (/\.(local|localhost|internal|lan|home|invalid|test|example|onion|arpa)$/.test(name)) return null
  return labels.every(s => !s.startsWith('xn--') && /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s)) ? name : null
}

function spf(record) {
  if (/^\s/.test(record)) return ['Review syntax', 'Leading whitespace before v=spf1 can prevent receivers from recognizing this SPF record.', 'Ask IT to remove the leading whitespace so the record starts with v=spf1, then check again.']
  if (!/^v=spf1(?: |$)/i.test(record)) return malformed
  const terms = record.split(/ +/).slice(1).filter(Boolean)
  for (const term of terms) {
    const ip = /^[+?~-]?ip([46]):(.*)$/i.exec(term)
    if (!ip) continue
    const [address, prefix, ...extra] = ip[2].split('/')
    const family = Number(ip[1])
    if (isIP(address) !== family || address.includes('%') || extra.length ||
        (prefix !== undefined && (!/^\d{1,3}$/.test(prefix) || Number(prefix) > (family === 4 ? 32 : 128)))) return malformed
  }
  const all = terms.find(t => /^[+?~-]?all$/i.test(t))
  if (terms.some(t => !/^(?:[+?~-]?(?:all|(?:include|exists):[^: ]+|ip[46]:\S+|(?:a|mx|ptr)(?::\S+|\/\S+)?)|[a-z][\w.-]*=.+)$/i.test(t)))
    return malformed
  if (/^\+?all$/i.test(all)) return ['Potential risk', 'The all rule allows any sender that reaches it.', 'Inventory legitimate senders and remove the unrestricted rule with your IT provider.']
  if (!all) return ['Review', 'No explicit catch-all rule was found. A redirect may supply another policy.', 'Ask IT to review the default result and any redirect.']
  return ['Record observed', 'The first all rule requests ' + ({'-':'fail','~':'soft fail','?':'neutral'})[all[0]] + ' for senders reaching it.', 'Confirm all mail services are covered and review the result for unlisted senders.']
}

const malformed = ['Review syntax', 'The record failed a basic format check.', 'Ask IT to validate the full record before changing DNS.']

function dmarc(record) {
  const parts = record.split(';').map(s => s.trim())
  if (!parts.at(-1)) parts.pop()
  const tags = new Map()
  for (const part of parts) {
    const match = /^([a-z][a-z0-9_]*)\s*=\s*(.+)$/i.exec(part)
    if (!match || tags.has(match[1].toLowerCase())) return malformed
    tags.set(match[1].toLowerCase(), match[2])
  }
  const p = tags.get('p')
  if (tags.get('v') !== 'DMARC1' || [...tags.keys()][1] !== 'p' || !['none','reject','quarantine'].includes(p)
      || (tags.has('pct') && !/^(?:100|\d{1,2})$/.test(tags.get('pct')))) return malformed
  if (p === 'none') return ['Monitoring only', 'The policy requests no action on failed alignment.', 'Review legitimate mail alignment before considering quarantine or rejection.']
  return ['Policy requested', 'The domain requests ' + p + ' for failing mail.' + (tags.has('pct') ? ' Published pct=' + tags.get('pct') + '. Receiver support may vary.' : ''), 'Check alignment for each sending service and review delivery reports with IT.']
}

function missing(isSpf, kind) {
  if (kind === 'NXDOMAIN' && isSpf) {
    return ['Name not found', 'The resolver reported that the submitted DNS name does not exist.', 'Confirm the spelling and DNS configuration with IT before changing email policies.']
  }
  return isSpf
    ? ['No direct record', 'SPF does not automatically inherit a parent policy.', 'Ask IT whether this exact domain sends mail and publish an SPF record here if needed.']
    : ['No direct record', 'An organizational-domain DMARC policy may still apply.', 'Ask IT to check the organizational-domain policy before publishing a direct DMARC record.']
}

export async function check(domain, lookup) {
  return Promise.all(['SPF','DMARC'].map(async type => {
    const isSpf = type === 'SPF'
    const name = isSpf ? domain : '_dmarc.' + domain
    let evidence, result
    try {
      const {kind,records:txt} = await lookup(name)
      if (!['TXT','NXDOMAIN','NODATA'].includes(kind) || !Array.isArray(txt) ||
          (kind === 'TXT') !== (txt.length > 0)) throw Error()
      const records = txt.filter(t => (isSpf ? /^\s*v\s*=\s*spf1(?!\d)/i : /^\s*v\s*=\s*dmarc1(?!\d)/i).test(t))
      evidence = records.join('\n')
      if (!records.length) {
        evidence = {
          NXDOMAIN:'NXDOMAIN for ' + name + '.',
          NODATA:'NOERROR/NODATA — no TXT records returned for ' + name + '.',
          TXT:'TXT records returned, but none matched ' + type + '.'
        }[kind]
        result = missing(isSpf,kind)
      }
      else if (records.length > 1) result = ['Multiple records', 'Conflicting policies may prevent evaluation.', 'Ask IT to consolidate the intended rules into one record.']
      else result = isSpf ? spf(records[0]) : dmarc(records[0])
    } catch (error) {
      evidence = error?.name === 'TimeoutError' ? 'DNS request timed out.' : 'DNS response unavailable or inconclusive.'
      result = ['Unknown', 'The lookup could not establish a policy.', 'Retry later or ask IT to check DNS resolution.']
    }
    const [status, meaning, action] = result
    const limits = 'Basic syntax only. ' + (isSpf ? 'No sender tests or recursive evaluation.' : 'Parent policies and actual receiver enforcement were not checked.')
    return {type,name,status,evidence,meaning,action,limits,time:new Date().toISOString()}
  }))
}
