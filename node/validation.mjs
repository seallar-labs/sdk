export class SigningError extends Error {
  constructor(code, status = 0) {
    super(code);
    this.name = 'SigningError';
    this.code = code;
    this.status = status;
  }
}

export function check(ok, code = 'invalid_response') {
  if (!ok) throw new SigningError(code);
}

export function id(value) {
  check(typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(value), 'invalid_identifier');
  return value;
}

export function base64(value, maxChars, code) {
  check(typeof value === 'string' && value.length >= 4 && value.length <= maxChars, code);
  const bytes = Buffer.from(value, 'base64');
  check(bytes.toString('base64') === value, code);
  return bytes;
}

export function record(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

// JSON.parse normally silently replaces duplicate names. Every colon outside
// strings must correspond to exactly one surviving object member.
export function parseObject(text, maxDepth = 24) {
  let count = 0;
  let depth = 0;
  let quoted = false;
  try {
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (quoted && ch === '\\') i++;
      else if (ch === '"') quoted = !quoted;
      else if (!quoted) {
        if (ch === ':') count++;
        if (ch === '{' || ch === '[') check(++depth <= maxDepth);
        if (ch === '}' || ch === ']') depth--;
      }
    }
    const parsed = JSON.parse(text, function (key, value, context) {
      if (record(value)) count -= Object.keys(value).length;
      // The receipt may encode a nonce as a JSON integer beyond JS precision.
      if (typeof value === 'number' && key === 'nonce') {
        check(/^\d+$/.test(context.source));
        return context.source;
      }
      if (typeof value === 'number' && Number.isInteger(value)) {
        check(/^-?\d+$/.test(context.source) && Number.isSafeInteger(value));
      }
      return value;
    });
    check(count === 0 && record(parsed));
    return parsed;
  } catch {
    throw new SigningError('invalid_json');
  }
}
