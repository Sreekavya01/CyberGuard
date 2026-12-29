import { useRef, useState } from 'react'
import { Bot, Eraser, Send, ShieldCheck, Sparkles } from 'lucide-react'
import { sendChatMessage } from '../services/chatService'
import '../ai-assistant.css'

const WELCOME = "Hello! I'm CyberGuard AI, your cybersecurity intelligence assistant. How can I help you today?"
const SUGGESTIONS = [
  'What is phishing?',
  'How can I protect my system from ransomware?',
  'How does CyberGuard detect threats?',
  'What should I do if I receive a suspicious URL?',
]

function initialMessage() {
  return [{ id: 'welcome', role: 'assistant', content: WELCOME }]
}

export default function AIAssistant() {
  const [messages, setMessages] = useState(initialMessage)
  const [draft, setDraft] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const requestId = useRef(0)

  const send = async (event, suggestion = '') => {
    event?.preventDefault()
    const message = (suggestion || draft).trim()
    if (!message || busy) return
    const history = messages.map(({ role, content }) => ({ role, content }))
    const userMessage = { id: `${Date.now()}-user`, role: 'user', content: message }
    const currentRequest = ++requestId.current
    setMessages((current) => [...current, userMessage])
    setDraft('')
    setError('')
    setBusy(true)
    try {
      const result = await sendChatMessage(message, history)
      if (currentRequest === requestId.current) {
        setMessages((current) => [...current, { id: `${Date.now()}-assistant`, role: 'assistant', content: result.reply, model: result.model }])
      }
    } catch (requestError) {
      if (currentRequest === requestId.current) setError(requestError.message || 'The assistant could not respond. Please try again.')
    } finally {
      if (currentRequest === requestId.current) setBusy(false)
    }
  }

  const clearChat = () => {
    requestId.current += 1
    setMessages(initialMessage())
    setDraft('')
    setError('')
    setBusy(false)
  }

  const handleKeyDown = (event) => {
    if (event.key === 'Enter' && !event.shiftKey) send(event)
  }

  return <div className="assistant-page">
    <div className="assistant-intro">
      <div>
        <div className="eyebrow">CYBERGUARD AI</div>
        <h2>Cybersecurity Intelligence Assistant</h2>
        <p>Ask for clear guidance on threats, prevention, incident response and CyberGuard capabilities.</p>
      </div>
      <button className="outline-btn assistant-clear" type="button" onClick={clearChat} disabled={busy}><Eraser size={15} /> Clear chat</button>
    </div>
    <div className="assistant-layout">
      <section className="assistant-panel" aria-label="CyberGuard AI conversation">
        <div className="assistant-status"><span className="assistant-status-dot" /> Protected assistant session <span>·</span> No chat history is stored</div>
        <div className="assistant-messages" aria-live="polite">
          {messages.map((item) => <div className={`assistant-message ${item.role}`} key={item.id}><div className="assistant-avatar">{item.role === 'assistant' ? <Bot size={16} /> : <ShieldCheck size={16} />}</div><div className="assistant-bubble"><p>{item.content}</p>{item.model && <small>Model: {item.model}</small>}</div></div>)}
          {busy && <div className="assistant-message assistant"><div className="assistant-avatar"><Bot size={16} /></div><div className="assistant-bubble typing" aria-label="CyberGuard AI is typing"><i /><i /><i /></div></div>}
        </div>
        {error && <div className="assistant-error" role="alert">{error}</div>}
        <form className="assistant-composer" onSubmit={send}><textarea value={draft} onChange={(event) => setDraft(event.target.value)} onKeyDown={handleKeyDown} placeholder="Ask CyberGuard AI about a cybersecurity concern..." rows="3" maxLength="8000" aria-label="Message CyberGuard AI" disabled={busy} /><div className="assistant-composer-footer"><span>Enter to send · Shift+Enter for a new line</span><button className="primary-btn" type="submit" disabled={busy || !draft.trim()}><Send size={15} /> {busy ? 'Thinking...' : 'Send'}</button></div></form>
      </section>
      <aside className="assistant-suggestions"><div className="assistant-suggestions-icon"><Sparkles size={18} /></div><span className="result-label">START WITH A QUESTION</span><h3>Explore CyberGuard AI</h3><p>Use one of these prompts or ask your own question.</p><div className="assistant-suggestion-list">{SUGGESTIONS.map((suggestion) => <button type="button" key={suggestion} onClick={(event) => send(event, suggestion)} disabled={busy}>{suggestion}<Send size={13} /></button>)}</div><div className="assistant-note"><ShieldCheck size={15} /><span>Responses are guidance, not a substitute for verified threat intelligence or professional incident response.</span></div></aside>
    </div>
  </div>
}
