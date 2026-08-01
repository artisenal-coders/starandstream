import http from 'http'

import nodemailer from 'nodemailer'

const PORT = Number(process.env.PORT) || 3000

// In-memory rate limiter, keyed by IP. Single-site service, so no siteId
// dimension needed (unlike the shared form-api this replaces).
const rateLimits = new Map<string, { count: number; windowStart: number }>()
const MAX_SUBMISSIONS = 3
const WINDOW_MS = 60 * 60 * 1000 // 1 hour

function checkRateLimit(ip: string): boolean {
  const now = Date.now()
  const entry = rateLimits.get(ip)

  if (!entry || now - entry.windowStart > WINDOW_MS) {
    rateLimits.set(ip, { count: 1, windowStart: now })
    return true
  }

  if (entry.count >= MAX_SUBMISSIONS) {
    return false
  }

  entry.count++
  return true
}

function sanitize(val: unknown): string {
  if (typeof val !== 'string') return ''
  return val
    .replace(/<[^>]*>/g, '') // strip html tags
    .trim()
}

async function verifyTurnstile(
  token: string,
  remoteIp: string,
  secretKey: string
): Promise<{ ok: boolean; reason?: string }> {
  if (!secretKey) return { ok: true }
  if (!token) return { ok: false, reason: 'Missing verification token.' }

  try {
    const params = new URLSearchParams({
      secret: secretKey,
      response: token,
      remoteip: remoteIp
    })

    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: params.toString()
    })

    if (!res.ok) {
      return { ok: false, reason: `HTTP error ${res.status}` }
    }

    const result = (await res.json()) as { success?: boolean; 'error-codes'?: string[] }
    return { ok: Boolean(result.success), reason: result['error-codes']?.join(',') }
  } catch (err: any) {
    console.error('[Turnstile] Verification failed', err)
    return { ok: false, reason: err.message }
  }
}

function sendJSON(res: http.ServerResponse, status: number, data: Record<string, any>): void {
  res.writeHead(status, { 'Content-Type': 'application/json' })
  res.end(JSON.stringify(data))
}

const server = http.createServer(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*')
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS')
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type')

  if (req.method === 'OPTIONS') {
    res.writeHead(204)
    res.end()
    return
  }

  if (req.method !== 'POST' || req.url !== '/submit') {
    sendJSON(res, 404, { error: 'Not found' })
    return
  }

  const clientIp =
    (req.headers['x-forwarded-for'] as string) || req.socket.remoteAddress || 'unknown'

  if (!checkRateLimit(clientIp)) {
    console.warn(`[Rate Limit] Exceeded for IP: ${clientIp}`)
    sendJSON(res, 429, { error: 'Too many submissions. Please try again later.', ok: false })
    return
  }

  let bodyStr = ''
  req.on('data', (chunk) => {
    bodyStr += chunk
  })
  req.on('end', async () => {
    try {
      const payload = JSON.parse(bodyStr || '{}')

      const name = sanitize(payload.name)
      const email = sanitize(payload.email)
      const phone = sanitize(payload.phone)
      const message = sanitize(payload.message)
      const turnstileToken = sanitize(payload.turnstileToken || payload.token)

      // Course pre-registration fields
      const role = sanitize(payload.role)
      const interest = sanitize(payload.interest)
      const courseName = sanitize(payload.courseName)

      if (!name || !email) {
        sendJSON(res, 400, { error: 'Name and email are required.', ok: false })
        return
      }

      const turnstileSecret = process.env.TURNSTILE_SECRET_KEY
      if (turnstileSecret) {
        const turnstile = await verifyTurnstile(turnstileToken, clientIp, turnstileSecret)
        if (!turnstile.ok) {
          console.error(`[Turnstile] Failed: ${turnstile.reason}`)
          sendJSON(res, 400, { error: 'Spam verification failed. Please try again.', ok: false })
          return
        }
      }

      const smtpHost = process.env.SMTP_HOST || 'smtp.zoho.com'
      const smtpPort = Number(process.env.SMTP_PORT) || 465
      const smtpUser = process.env.SMTP_USER
      const smtpPass = process.env.SMTP_PASS
      const fromEmail = process.env.FROM_EMAIL
      const toEmail = process.env.TO_EMAIL

      if (!smtpUser || !smtpPass || !fromEmail || !toEmail) {
        console.error('[SMTP] Missing configuration credentials')
        sendJSON(res, 500, { error: 'Email service is currently unavailable.', ok: false })
        return
      }

      let subject = `Contact Form Submission from ${name}`
      const textParts: string[] = []

      if (courseName) {
        // Course registration format
        subject = `Course Pre-registration: ${courseName} - ${name}`
        textParts.push(`Course Name: ${courseName}`)
        textParts.push(`Name: ${name}`)
        textParts.push(`Email: ${email}`)
        if (role) textParts.push(`Role: ${role}`)
        if (interest) textParts.push(`\nInterest / Motivation:\n${interest}`)
      } else {
        // Standard contact form format
        textParts.push(`Name: ${name}`)
        textParts.push(`Email: ${email}`)
        if (phone) textParts.push(`Phone: ${phone}`)
        if (message) textParts.push(`\nMessage:\n${message}`)
      }

      const textBody = textParts.join('\n')

      const transporter = nodemailer.createTransport({
        host: smtpHost,
        port: smtpPort,
        secure: smtpPort === 465,
        auth: { user: smtpUser, pass: smtpPass }
      })

      console.log(`[SMTP] Sending email from ${fromEmail} to ${toEmail}`)
      await transporter.sendMail({
        from: fromEmail,
        to: toEmail,
        replyTo: email,
        subject,
        text: textBody
      })

      console.log('[SMTP] Email successfully sent')
      sendJSON(res, 200, { ok: true, success: true })
    } catch (err) {
      console.error('[Error] Processing submission:', err)
      sendJSON(res, 500, {
        error: 'Failed to process submission. Please try again later.',
        ok: false
      })
    }
  })
})

server.listen(PORT, () => {
  console.log(`[Server] Mail API listening on port ${PORT}`)
})
