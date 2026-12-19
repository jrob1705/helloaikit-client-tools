// privacy-redactor.js - browser-local PII / secret redaction with numbered,
// reversible placeholders. Zero dependencies, zero network calls.

/** Placeholder labels, one per detector kind. */
export const REDACTION_KINDS = Object.freeze(['KEY', 'CARD', 'EMAIL', 'IP', 'PHONE']);

const PATTERNS = [
  // Private key blocks (multi-line).
  {
    kind: 'KEY',
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  },
  // Well-known API key / token shapes.
  {
    kind: 'KEY',
    regex: /\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36})\b/g,
  },
  // JSON Web Tokens.
  { kind: 'KEY', regex: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g },
  // Labelled secrets: "password: value", "api_key = value".
  {
    kind: 'KEY',
    regex: /\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)(\s*[:=]\s*)(["']?)([^\s"',;]{4,})\2/gi,
    group: 3,
  },
  // Payment card numbers: 13-19 digits, optional single spaces or dashes.
  { kind: 'CARD', regex: /\b\d(?:[ -]?\d){12,18}\b/g, validate: luhnValid },
  // Email addresses.
  { kind: 'EMAIL', regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b/g },
  // IPv4 addresses.
  {
    kind: 'IP',
    regex: /\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b/g,
  },
  // IPv6 addresses (full and compressed forms).
  {
    kind: 'IP',
    regex: /(?<![\w:])(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}(?![\w:])|(?<![\w:])(?:[0-9A-Fa-f]{1,4}:){1,6}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,5})?(?![\w:])/g,
  },
  // Phone numbers: optional +country code, 10-15 digits with separators.
  {
    kind: 'PHONE',
    regex: /(?<![\w+])(?:\+\d{1,3}[ .-]?)?(?:\(\d{2,4}\)[ .-]?|\d{2,4}[ .-])\d{2,4}[ .-]\d{2,4}(?:[ .-]\d{2,4})?(?![\w])|(?<![\w+])\+\d{1,3}[ .-]?\d{6,12}(?![\w])/g,
    validate: (value) => {
      const digits = value.replace(/\D/g, '').length;
      // Four dot-separated groups (e.g. version strings) are not phone numbers.
      if (/^\d+(?:\.\d+){3}$/.test(value.trim())) return false;
      return digits >= 10 && digits <= 15;
    },
  },
];

/** Luhn checksum used to avoid flagging arbitrary long numbers as cards. */
export function luhnValid(value) {
  const digits = String(value).replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Redact sensitive values in text.
 *
 * @param {string} input
 * @param {{ customTerms?: string[], kinds?: string[] }} [options]
 *   customTerms: extra literal strings (e.g. customer names) replaced with [TERM_n].
 *   kinds: subset of REDACTION_KINDS to enable (default: all).
 * @returns {{ text: string, map: Record<string,string>, findings: Array<{placeholder:string, kind:string, count:number}>, count: number }}
 *   map maps each placeholder to the original value, for restoreRedactedText.
 */
export function redactSensitiveText(input, options = {}) {
  const source = String(input ?? '');
  const enabled = new Set(options.kinds ?? REDACTION_KINDS);
  const matches = [];

  for (const pattern of PATTERNS) {
    if (!enabled.has(pattern.kind)) continue;
    const regex = new RegExp(pattern.regex.source, pattern.regex.flags);
    for (const match of source.matchAll(regex)) {
      let start = match.index;
      let value = match[0];
      if (pattern.group) {
        const inner = match[pattern.group];
        start += match[0].lastIndexOf(inner);
        value = inner;
      }
      if (!value || (pattern.validate && !pattern.validate(value))) continue;
      matches.push({ start, end: start + value.length, value, kind: pattern.kind });
    }
  }

  for (const term of options.customTerms ?? []) {
    const literal = String(term ?? '').trim();
    if (!literal) continue;
    const regex = new RegExp(escapeRegExp(literal), 'gi');
    for (const match of source.matchAll(regex)) {
      matches.push({ start: match.index, end: match.index + match[0].length, value: match[0], kind: 'TERM' });
    }
  }

  // Earliest match first; on ties prefer the longer (more specific) match.
  matches.sort((a, b) => a.start - b.start || b.end - a.end);

  const accepted = [];
  let cursor = 0;
  for (const match of matches) {
    if (match.start < cursor) continue; // overlaps an earlier accepted match
    accepted.push(match);
    cursor = match.end;
  }

  const counters = Object.create(null);
  const byValue = new Map();
  const map = {};
  const counts = new Map();
  let out = '';
  let last = 0;
  for (const match of accepted) {
    const key = match.kind + '\u0000' + match.value;
    let placeholder = byValue.get(key);
    if (!placeholder) {
      counters[match.kind] = (counters[match.kind] ?? 0) + 1;
      placeholder = '[' + match.kind + '_' + counters[match.kind] + ']';
      byValue.set(key, placeholder);
      map[placeholder] = match.value;
    }
    counts.set(placeholder, (counts.get(placeholder) ?? 0) + 1);
    out += source.slice(last, match.start) + placeholder;
    last = match.end;
  }
  out += source.slice(last);

  const findings = Object.keys(map).map((placeholder) => ({
    placeholder,
    kind: placeholder.slice(1, placeholder.indexOf('_')),
    count: counts.get(placeholder) ?? 0,
  }));
  return { text: out, map, findings, count: accepted.length };
}

/**
 * Restore original values from a redacted text using the map returned by
 * redactSensitiveText. Placeholders not present in the map are left as-is.
 *
 * @param {string} redactedText
 * @param {Record<string,string>} map
 * @returns {string}
 */
export function restoreRedactedText(redactedText, map) {
  let out = String(redactedText ?? '');
  const entries = Object.entries(map ?? {}).sort((a, b) => b[0].length - a[0].length);
  for (const [placeholder, original] of entries) {
    out = out.replace(new RegExp(escapeRegExp(placeholder), 'g'), () => original);
  }
  return out;
}
