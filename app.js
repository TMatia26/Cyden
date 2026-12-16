const form = document.querySelector('form')
const button = form.querySelector('button')
const message = document.querySelector('#message')
const results = document.querySelector('#results')

function add(parent,tag,text) {
  const element = document.createElement(tag)
  element.textContent = text
  parent.append(element)
  return element
}

form.addEventListener('submit', async event => {
  event.preventDefault()
  results.replaceChildren()
  message.classList.remove('error')
  button.disabled = true
  message.textContent = 'Checking public DNS records…'
  try {
    const response = await fetch('/api/check',{
      method:'POST', headers:{'Content-Type':'application/json'},
      body:JSON.stringify({domain:form.elements.domain.value}),
      signal:AbortSignal.timeout(9000)
    })
    if (!response.ok) {
      message.classList.add('error')
      message.textContent = response.status === 429 ? 'Check limit reached. Try again in one minute.' :
        response.status === 400 ? 'Enter a public ASCII domain such as example.com, without a URL or port.' : 'Check unavailable. Please retry.'
      return
    }
    const {domain,findings} = await response.json()
    add(results,'h2','Email policies for ' + domain)
    for (const item of findings) {
      const card = add(results,'article','')
      add(card,'h3',item.type + ' · ' + item.status)
      add(card,'p',item.meaning)
      add(card,'strong','TXT at ' + item.name)
      add(card,'pre',item.evidence)
      add(card,'strong','Next step for IT')
      add(card,'p',item.action)
      add(card,'small',item.limits + ' Checked ' + new Date(item.time).toLocaleString())
    }
    message.textContent = 'Lookup finished. Review both findings below.'
    results.focus()
  } catch {
    message.classList.add('error')
    message.textContent = 'Could not complete the check. Please retry.'
  }
  finally { button.disabled = false }
})
