interface CaptureBody {
  data: string
  format: string
  size?: number
  captured_size?: number
  content_type?: string
  content_encoding?: string
  decoded?: boolean
  truncated: boolean
  blob?: boolean
  filename?: string
  content_range?: string
}

interface CaptureMessage {
  headers: Record<string, string[]> | null
  headers_truncated: boolean
  trailers?: Record<string, string[]>
  trailers_truncated?: boolean
  grpc?: { protocol?: string, status?: string, message?: string, messages: GRPCMessage[], truncated?: boolean }
  body: CaptureBody
}

interface GRPCMessage {
  size: number
  compressed?: boolean
  truncated?: boolean
  fields?: ProtoField[]
}

interface ProtoField {
  number: number
  wire: number
  value?: string
  fields?: ProtoField[]
}

interface WebSocketFrame {
  direction: string
  opcode: number
  size: number
  text?: string
  preview?: string
  fields?: ProtoField[]
  truncated: boolean
  close_code?: number
  compressed?: boolean
}

interface SSEEvent {
  index: number
  event?: string
  id?: string
  data?: string
  retry?: number
  size: number
  offset_ms?: number
  truncated?: boolean
}

interface RewriteMatch {
  rule_index: number
  pattern: string
  phase: string
  state: string
  actions?: string[]
  redirect?: string
  original_status?: number
  duration_us: number
  headers?: { name: string, before?: string[], after?: string[], truncated: boolean }[]
  body?: { before: number, after: number }
  error?: string
}

export interface CaptureDetail {
  method: string
  host: string
  status: number
  outbound: string
  duration_ms: number
  streaming?: boolean
  protocol?: string
  sequence?: number
  passthrough_reason?: string
  ca_stores?: { user: string, system: string }
  source_app?: { uid: number, user_id: number, package?: string }
  exit?: { inbound?: string, chain?: { tag: string, type: string }[], remote?: string, package?: string, uid?: number, process?: string }
  http?: {
    url: string
    url_truncated: boolean
    request: CaptureMessage
    response: CaptureMessage
    rewrites?: RewriteMatch[]
    websocket?: { frames: WebSocketFrame[], truncated: boolean, messages?: WebSocketFrame[], messages_truncated?: boolean }
    sse?: { events: SSEEvent[], comment_count?: number, truncated?: boolean }
  }
}

const states: Record<string, string> = {
  applied: '已重写', no_change: '未修改', shadowed: '前序规则优先', not_reached: '未进入阶段', error: '重写错误',
}
const errors: Record<string, string> = {
  busy: '脚本执行器繁忙', deadline: '脚本超时', body_unavailable: '正文无法重写',
  invalid_result: '脚本结果无效', script_error: '脚本执行失败',
}
const passthroughReasons: Record<string, string> = {
  certificate_rejected: '客户端拒绝 TLS 证书', certificate_bypassed: '证书拒绝后的跳过连接',
  client_ca_untrusted: '客户端不信任证书颁发机构', ech_required: '客户端要求 TLS 加密握手（ECH）',
  excluded_host: '主机在排除名单中',
  client_handshake_closed: '客户端在 TLS 握手期间关闭连接',
  client_handshake_timeout: '客户端 TLS 握手超时', client_handshake_failed: '客户端 TLS 握手失败',
  upstream_handshake_timeout: '上游 TLS 握手超时', upstream_handshake_failed: '上游 TLS 握手失败',
  client_closed_after_handshake: '客户端在握手完成后立即关闭（应用层证书钉扎）',
  upstream_tls_rejected: '上游证书无法验证或拒绝握手',
  host_not_selected: '主机未选中解密', decryption_disabled: 'HTTPS 解密已关闭',
  decryption_unavailable: 'HTTPS 解密不可用', non_tls: '非 TLS 流量',
  sniff_timeout: '协议识别超时', unsupported_alpn: '不支持的 TLS 应用协议',
  protocol_unidentified: '协议无法识别', tls_hello_unavailable: '无法识别 TLS ClientHello',
  tls_host_unavailable: '无法识别 TLS 主机',
  alpn_incompatible: 'ALPN 不兼容 · 已关闭连接',
  alpn_bypassed: 'ALPN 不兼容 · 本次透传',
}

const caStoreLabels: Record<string, string> = { present: '已找到', absent: '未找到', unknown: '未知' }

function element<K extends keyof HTMLElementTagNameMap>(tag: K, text?: string): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag)
  if (text !== undefined) node.textContent = text
  return node
}

function section(title: string, open = false): HTMLDetailsElement {
  const node = element('details')
  node.open = open
  node.append(element('summary', title))
  return node
}

function line(parent: HTMLElement, key: string, value: string | number | undefined) {
  if (value === undefined || value === '') return
  const row = element('div')
  row.className = 'capture-line'
  row.append(element('strong', key), element('span', String(value)))
  parent.append(row)
}

function copy(label: string, value: string) {
  const button = element('button', label)
  button.type = 'button'
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(value)
      button.textContent = '已复制'
    } catch {
      button.textContent = '复制失败'
    }
  })
  return button
}

export function formatCaptureBody(data: string, type?: string): string {
  const mime = type?.split(';', 1)[0].trim().toLowerCase()
  try {
    if (mime === 'application/json' || mime?.endsWith('+json')) return JSON.stringify(JSON.parse(data), null, 2)
    if (mime === 'application/x-www-form-urlencoded') {
      return Array.from(new URLSearchParams(data), ([key, value]) => `${key} = ${value}`).join('\n')
    }
    if (mime && (['text/html', 'text/xml', 'application/xml', 'image/svg+xml'].includes(mime) || mime.endsWith('+xml'))) {
      return data.replace(/>\s*(?=<)/g, '>\n')
    }
    return data
  } catch {
    return data
  }
}

export function captureHex(data: string): string {
  try {
    return Array.from(atob(data), (value, index) =>
      `${index ? index % 16 === 0 ? '\n' : ' ' : ''}${value.charCodeAt(0).toString(16).padStart(2, '0')}`).join('')
  } catch {
    return data
  }
}

export function asCaptureCurl(method: string, detail: NonNullable<CaptureDetail['http']>, protocol?: string, streaming?: boolean): string {
  const quote = (value: string) => `'${value.replace(/'/g, `'\"'\"'`)}'`
  const request = detail.request
  const body = request.body
  const headers = request.headers ?? {}
  let encoded: string | null = null
  if (body.format === 'base64') encoded = body.data
  else if (body.data.includes('\u0000')) {
    const bytes = new TextEncoder().encode(body.data)
    encoded = btoa(Array.from(bytes, b => String.fromCharCode(b)).join(''))
  }
  const args: string[] = ['curl -q --globoff']
  if (protocol === 'h2') args.push('--http2')
  if (detail.sse) args.push('--no-buffer')
  args.push(`--request ${quote(method)}`)
  for (const [name, values] of Object.entries(headers)) {
    const lower = name.toLowerCase()
    if (lower === 'content-length' || lower === 'transfer-encoding' || lower === 'proxy-authorization' ||
      (body.decoded && lower === 'content-encoding')) continue
    for (const val of values) {
      args.push(`--header ${quote(val === '' ? `${name};` : `${name}: ${val}`)}`)
    }
  }
  if (body.data.length > 0) {
    if (!Object.keys(headers).some(k => k.toLowerCase() === 'content-type')) {
      args.push(`--header 'Content-Type:'`)
    }
    if (encoded !== null) args.push('--data-binary @-')
    else if (body.data.startsWith('@')) args.push(`--data-raw ${quote(body.data)}`)
    else args.push(`--data-binary ${quote(body.data)}`)
  }
  args.push(`-- ${quote(detail.url)}`)
  const joined = args.join(' ')
  const command = encoded ? `printf %s ${quote(encoded)} | base64 -d | ${joined}` : joined
  const incomplete = streaming || detail.url_truncated || request.headers_truncated ||
    Boolean(request.trailers && Object.keys(request.trailers).length) || request.trailers_truncated ||
    body.truncated || body.blob
  return incomplete ? `# Capture incomplete; replay may differ\n${command}` : command
}

function fields(title: string, data: Record<string, string[]> | null, truncated?: boolean) {
  const headers = section(title, true)
  const lines: string[] = []
  for (const [name, values] of Object.entries(data ?? {})) {
    for (const value of values) {
      const full = `${name}: ${value}`
      const row = section(full)
      row.append(copy('复制名称', name), copy('复制值', value), copy('复制整条', full))
      headers.append(row)
      lines.push(full)
    }
  }
  if (lines.length) headers.append(copy(`复制所有${title}`, lines.join('\n')))
  else headers.append(element('p', `没有${title}`))
  if (truncated) headers.append(element('p', `部分${title}已截断`))
  return headers
}

function protoFields(parent: HTMLElement, entries: ProtoField[]) {
  for (const field of entries) {
    const key = `#${field.number} · wire ${field.wire}`
    if (field.fields?.length) {
      const nested = section(key, true)
      protoFields(nested, field.fields)
      parent.append(nested)
    } else line(parent, key, field.value ?? '—')
  }
}

function grpcSectionTitle(protocol?: string): string {
  if (protocol === 'protobuf') return 'Protobuf'
  if (protocol === 'grpc-web') return 'gRPC-Web · Protobuf'
  return 'gRPC · Protobuf'
}

function message(title: string, data: CaptureMessage) {
  const node = section(title)
  node.append(fields('头字段', data.headers, data.headers_truncated))
  if (data.trailers || data.trailers_truncated) node.append(fields('尾字段（Trailers）', data.trailers ?? null, data.trailers_truncated))
  if (data.grpc) {
    const grpc = section(grpcSectionTitle(data.grpc.protocol), true)
    line(grpc, 'grpc-status', data.grpc.status)
    line(grpc, 'grpc-message', data.grpc.message)
    data.grpc.messages.forEach((msg, index) => {
      const row = section(`消息 ${index + 1} · ${msg.size} 字节${msg.compressed ? ' · 压缩' : ''}`, true)
      protoFields(row, msg.fields ?? [])
      if (msg.truncated) row.append(element('p', '消息无法完整解析。'))
      grpc.append(row)
    })
    if (data.grpc.truncated) grpc.append(element('p', '仅显示部分消息。'))
    node.append(grpc)
  }

  const body = data.body
  const payload = section(['正文', body.content_type, body.size === undefined ? '' : `${body.size} 字节`,
    body.content_encoding, body.decoded ? '已解压' : '', body.format === 'base64' ? 'Base64' : '', body.truncated ? '已截断' : ''].filter(Boolean).join(' · '))
  if (body.truncated || body.blob) line(payload, '已捕获大小', body.captured_size)
  line(payload, '文件名', body.filename)
  line(payload, '响应分段', body.content_range)
  if (body.blob) payload.append(element('p', '二进制正文已保存在本地；可在 Android 管理器中预览或导出已保留的字节。'))
  else if (!body.data) payload.append(element('p', body.format === 'binary' ? '未保留二进制正文' : '没有正文'))
  else {
    payload.addEventListener('toggle', () => {
      if (!payload.open || payload.querySelector('pre')) return
      const pretty = body.format === 'text' ? formatCaptureBody(body.data, body.content_type) : captureHex(body.data)
      const code = element('pre', pretty)
      if (pretty !== body.data) {
        const toggle = element('button', '显示原始正文')
        toggle.type = 'button'
        toggle.addEventListener('click', () => {
          const raw = code.textContent === pretty
          code.textContent = raw ? body.data : pretty
          toggle.textContent = raw ? '格式化正文' : '显示原始正文'
        })
        payload.append(toggle)
      }
      payload.append(copy('复制正文', body.data), code)
    })
  }
  node.append(payload)
  return node
}

export function renderCaptureDetail(data: CaptureDetail): HTMLElement {
  const article = element('article')
  article.className = 'capture-detail'
  const overview = section('概览与代理出口', true)
  line(overview, '会话', `${data.method} ${data.host}${data.status > 0 ? ` · ${data.status}` : ''}${data.streaming ? ' · 流式传输中' : ''}`)
  line(overview, '耗时', `${data.duration_ms} ms`)
  line(overview, '协议', data.protocol)
  line(overview, '连接内序号', data.sequence)
  line(overview, '完整 URL', data.http?.url)
  if (data.http?.url_truncated) overview.append(element('p', 'URL 已截断'))
  if (data.http) {
    overview.append(copy('复制 URL', data.http.url))
    if (!data.http.websocket && (data.http.url.startsWith('http://') || data.http.url.startsWith('https://'))) {
      overview.append(copy('复制为 cURL', asCaptureCurl(data.method, data.http, data.protocol, data.streaming)))
    }
  }
  line(overview, '入站', data.exit?.inbound)
  line(overview, '匹配的出站', data.outbound)
  if (data.passthrough_reason) {
    line(overview, '连接原因', passthroughReasons[data.passthrough_reason] ?? data.passthrough_reason)
    if (['certificate_rejected', 'certificate_bypassed', 'client_ca_untrusted', 'client_closed_after_handshake'].includes(data.passthrough_reason)) {
      if (data.ca_stores) {
        line(overview, 'Android 用户证书库中的 CA', caStoreLabels[data.ca_stores.user] ?? caStoreLabels.unknown)
        line(overview, '系统证书库中的 CA（init 命名空间）', caStoreLabels[data.ca_stores.system] ?? caStoreLabels.unknown)
      }
      overview.append(element('p', '证书库中有 CA 不代表应用信任它。必要时安装调试 CA 或开启系统信任，重启应用并清除证书跳过记录后再试。'))
    }
  }
  line(overview, '代理出口链', data.exit?.chain?.map(hop => `${hop.tag} (${hop.type})`).join(' → '))
  line(overview, '传输对端', data.exit?.remote)
  line(overview, '来源应用', data.source_app?.package ?? data.exit?.package)
  line(overview, 'UID', data.source_app?.uid ?? data.exit?.uid)
  line(overview, 'Android 用户', data.source_app?.user_id)
  line(overview, '进程', data.exit?.process)
  article.append(overview)
  if (!data.http) {
    article.append(element('p', '该连接仅捕获元数据。'))
    return article
  }
  const matches = data.http.rewrites ?? []
  const rewrites = section(`重写规则 · ${matches.length}`, matches.length > 0)
  if (!matches.length) rewrites.append(element('p', '该会话没有匹配的重写规则。'))
  for (const rule of matches) {
    const row = section(`规则 ${rule.rule_index + 1} · ${rule.phase === 'request' ? '请求' : '响应'} · ${states[rule.state] ?? rule.state}`)
    line(row, '匹配表达式', rule.pattern)
    if (rule.state !== 'shadowed' && rule.state !== 'not_reached') line(row, '脚本耗时', `${rule.duration_us} μs`)
    if (rule.error) line(row, '错误', errors[rule.error] ?? rule.error)
    if (rule.actions?.includes('reject')) row.append(element('p', '请求已拦截'))
    line(row, '重定向目标', rule.redirect)
    if (rule.original_status !== undefined) line(row, 'HTTP 状态', `${rule.original_status} → ${data.status}`)
    if (rule.body) line(row, '正文大小', `${rule.body.before} → ${rule.body.after} 字节`)
    for (const change of rule.headers ?? []) {
      const before = change.before?.join('\n') ?? '—'
      const after = change.after?.join('\n') ?? '—'
      line(row, change.name, `${before} → ${after}${change.truncated ? '（已截断）' : ''}`)
    }
    rewrites.append(row)
  }
  article.append(rewrites, message('请求', data.http.request), message('响应', data.http.response))
  if (data.http.sse) {
    article.append(sseDetails(data.http.sse))
  }
  if (data.http.websocket) {
    const ws = data.http.websocket
    if (ws.messages) article.append(socketDetails('WebSocket 消息', ws.messages, ws.messages_truncated))
    article.append(socketDetails('WebSocket 帧', ws.frames ?? [], ws.truncated))
  }
  return article
}

function sseDetails(sse: NonNullable<NonNullable<CaptureDetail['http']>['sse']>) {
  const container = section(`SSE 事件流 · ${sse.events.length}`, true)
  if (sse.comment_count) line(container, '心跳与注释行', sse.comment_count)
  if (!sse.events.length) container.append(element('p', '尚未收到已提交的 SSE 事件。'))
  for (const ev of sse.events) {
    const title = [`#${ev.index}`, ev.event || 'message', ev.offset_ms === undefined ? '' : `+${ev.offset_ms} ms`, `${ev.size} 字节`].filter(Boolean).join(' · ')
    const row = section(title, ev.index <= 8)
    line(row, 'id', ev.id)
    line(row, 'retry', ev.retry === undefined ? undefined : `${ev.retry} ms`)
    if (ev.data) {
      row.append(element('pre', formatCaptureBody(ev.data, 'application/json')))
    }
    if (ev.truncated) row.append(element('p', '事件内容已截断。'))
    container.append(row)
  }
  if (sse.truncated) container.append(element('p', '仅显示部分 SSE 事件或流尚未结束。'))
  return container
}

function socketDetails(title: string, frames: WebSocketFrame[], truncated?: boolean) {
  const socket = section(title, true)
  for (const frame of frames) {
    line(socket, frame.direction === 'send' ? '发送' : '接收',
      `0x${frame.opcode.toString(16)} · ${frame.size} 字节${frame.compressed ? ' · 压缩' : ''}`)
    line(socket, '关闭码', frame.close_code)
    if (frame.fields?.length) protoFields(socket, frame.fields)
    if (frame.text) socket.append(element('pre', frame.text))
    else if (frame.preview) socket.append(element('pre', frame.preview))
    if (frame.truncated) socket.append(element('p', '预览不完整。'))
  }
  if (truncated) socket.append(element('p', '仅显示前 64 条。'))
  return socket
}
