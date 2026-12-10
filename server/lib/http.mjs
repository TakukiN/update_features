// 応答の共通部品: セキュリティヘッダ（S36）、定型のエラー（S33）、本文の上限（S30）

export const SECURITY_HEADERS = {
  'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'same-origin',
  'strict-transport-security': 'max-age=31536000',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
};

export const ERRORS = {
  400: 'bad_request', 401: 'unauthorized', 403: 'forbidden', 404: 'not_found', 405: 'method_not_allowed',
  408: 'request_timeout', 413: 'payload_too_large', 415: 'unsupported_media_type', 416: 'range_not_satisfiable',
  409: 'conflict', 422: 'unprocessable', 429: 'too_many_requests', 431: 'header_too_large', 500: 'internal_error', 503: 'setup_required', 507: 'insufficient_storage',
};

export function send(res, code, body, headers = {}) {
  if (res.headersSent) return res.end();
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
  res.writeHead(code, { ...SECURITY_HEADERS, 'content-length': buf.length, ...headers });
  res.end(buf);
}

export function json(res, code, obj, headers = {}) {
  send(res, code, JSON.stringify(obj), { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers });
}

/** 内部の情報を含まない定型のエラー */
export function error(res, code, extra = {}) {
  json(res, code, { error: ERRORS[code] || 'error', ...extra });
}

export class BodyError extends Error {
  constructor(code) { super(ERRORS[code]); this.status = code; }
}

/** 本文を読む。上限を超えたら 413 */
export function readBody(req, limit = 64 * 1024) {
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers['content-length'] || 0);
    if (declared > limit) { req.resume(); return reject(new BodyError(413)); }
    const chunks = [];
    let n = 0;
    req.on('data', (c) => {
      n += c.length;
      if (n > limit) { req.removeAllListeners('data'); req.resume(); reject(new BodyError(413)); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', () => reject(new BodyError(400)));
  });
}

export function parseJson(buf) {
  try {
    const v = JSON.parse(buf.toString('utf8') || '{}');
    if (v === null || typeof v !== 'object' || Array.isArray(v)) throw new Error();
    return v;
  } catch {
    throw new BodyError(400);
  }
}
