// table-sanitizer.js - parse Markdown / TSV / CSV tables in the browser,
// neutralize spreadsheet formula injection, and detect numeric/date cells.
// Zero dependencies, zero network calls.

const FORMULA_PREFIXES = ['=', '+', '-', '@', '\t', '\r'];

function splitMarkdownRow(line) {
  let row = line.trim();
  if (row.startsWith('|')) row = row.slice(1);
  if (row.endsWith('|') && !row.endsWith('\\|')) row = row.slice(0, -1);
  const cells = [];
  let cell = '';
  for (let i = 0; i < row.length; i++) {
    const ch = row[i];
    if (ch === '\\' && row[i + 1] === '|') {
      cell += '|';
      i++;
    } else if (ch === '|') {
      cells.push(cell.trim());
      cell = '';
    } else {
      cell += ch;
    }
  }
  cells.push(cell.trim());
  return cells;
}

function isMarkdownSeparator(line) {
  const cells = splitMarkdownRow(line);
  return cells.length > 0 && cells.every((c) => /^:?-{1,}:?$/.test(c.replace(/\s+/g, '')));
}

function markdownAlignments(line) {
  return splitMarkdownRow(line).map((c) => {
    const s = c.replace(/\s+/g, '');
    if (s.startsWith(':') && s.endsWith(':')) return 'center';
    if (s.endsWith(':')) return 'right';
    if (s.startsWith(':')) return 'left';
    return null;
  });
}

/** Split delimited text (CSV/TSV) with RFC 4180 style quoting. */
export function parseDelimited(text, delimiter = ',') {
  const rows = [];
  let row = [];
  let cell = '';
  let quoted = false;
  const src = String(text ?? '').replace(/\r\n?/g, '\n');
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (quoted) {
      if (ch === '"') {
        if (src[i + 1] === '"') {
          cell += '"';
          i++;
        } else {
          quoted = false;
        }
      } else {
        cell += ch;
      }
    } else if (ch === '"' && cell === '') {
      quoted = true;
    } else if (ch === delimiter) {
      row.push(cell);
      cell = '';
    } else if (ch === '\n') {
      row.push(cell);
      rows.push(row);
      row = [];
      cell = '';
    } else {
      cell += ch;
    }
  }
  if (cell !== '' || row.length > 0) {
    row.push(cell);
    rows.push(row);
  }
  return rows.filter((r) => !(r.length === 1 && r[0].trim() === ''));
}

/** Guess the table format: 'markdown', 'tsv' or 'csv'. */
export function detectTableFormat(text) {
  const lines = String(text ?? '').split(/\r?\n/).filter((l) => l.trim() !== '');
  if (lines.length >= 2 && lines.some((l) => isMarkdownSeparator(l)) && lines[0].includes('|')) return 'markdown';
  if (lines.some((l) => l.includes('\t'))) return 'tsv';
  if (lines.some((l) => l.includes('|'))) return 'markdown';
  return 'csv';
}

function padRows(rows) {
  const width = rows.reduce((max, r) => Math.max(max, r.length), 0);
  return rows.map((r) => {
    const copy = r.slice();
    while (copy.length < width) copy.push('');
    return copy;
  });
}

/**
 * Parse a Markdown, TSV or CSV table.
 *
 * @param {string} text
 * @param {{ format?: 'auto'|'markdown'|'tsv'|'csv', header?: boolean }} [options]
 * @returns {{ format: string, headers: string[], rows: string[][], alignments: (string|null)[], columnCount: number }}
 */
export function parseMarkdownTable(text, options = {}) {
  const format = !options.format || options.format === 'auto' ? detectTableFormat(text) : options.format;
  let headers = [];
  let rows = [];
  let alignments = [];
  const hasHeader = options.header !== false;

  if (format === 'markdown') {
    const lines = String(text ?? '')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l !== '' && !/^```/.test(l));
    const sepIndex = lines.findIndex((l, i) => i > 0 && isMarkdownSeparator(l));
    if (sepIndex > 0) {
      headers = splitMarkdownRow(lines[sepIndex - 1]);
      alignments = markdownAlignments(lines[sepIndex]);
      rows = lines.filter((_, i) => i !== sepIndex - 1 && i !== sepIndex).map(splitMarkdownRow);
    } else {
      const all = lines.map(splitMarkdownRow);
      if (hasHeader && all.length) {
        headers = all[0];
        rows = all.slice(1);
      } else {
        rows = all;
      }
    }
  } else {
    const all = parseDelimited(text, format === 'tsv' ? '\t' : ',').map((r) => r.map((c) => c.trim()));
    if (hasHeader && all.length) {
      headers = all[0];
      rows = all.slice(1);
    } else {
      rows = all;
    }
  }

  const padded = padRows(headers.length ? [headers, ...rows] : rows);
  if (headers.length) {
    headers = padded[0];
    rows = padded.slice(1);
  } else {
    rows = padded;
  }
  const columnCount = headers.length || (rows[0] ? rows[0].length : 0);
  while (alignments.length < columnCount) alignments.push(null);
  return { format, headers, rows, alignments: alignments.slice(0, columnCount), columnCount };
}

/**
 * Neutralize spreadsheet formula injection. Cells whose first character is
 * =, +, -, @, tab or carriage return are prefixed with a single quote so
 * Excel and Google Sheets treat them as plain text. Plain negative numbers
 * such as -12.5 are left unchanged unless options.guardNegativeNumbers.
 *
 * @param {unknown} value
 * @param {{ guardNegativeNumbers?: boolean }} [options]
 * @returns {string}
 */
export function neutralizeFormulaCell(value, options = {}) {
  const text = value === null || value === undefined ? '' : String(value);
  if (!text) return text;
  const first = text[0];
  if (!FORMULA_PREFIXES.includes(first)) return text;
  if ((first === '-' || first === '+') && !options.guardNegativeNumbers && /^[+-]?(?:\d+(?:\.\d+)?|\.\d+)$/.test(text.trim())) {
    return text;
  }
  if (text.startsWith("'")) return text;
  return "'" + text;
}

const ISO_DATE = /^(\d{4})-(\d{2})-(\d{2})$/;
const SLASH_DATE = /^(\d{1,2})\/(\d{1,2})\/(\d{4})$/;
const NUMBER = /^[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?$|^[+-]?\.\d+$/;
const CURRENCY = /^([+-]?)([$€£¥]|CA\$|US\$)\s?(\d{1,3}(?:,\d{3})+|\d+)(?:\.(\d+))?$|^([$€£¥])\s?\(([\d,.]+)\)$/;
const PERCENT = /^([+-]?(?:\d+(?:\.\d+)?|\.\d+))\s?%$/;

/**
 * Detect the type of a cell.
 *
 * @param {unknown} value
 * @returns {{ type: 'empty'|'number'|'currency'|'percent'|'date'|'boolean'|'text', value: unknown, raw: string }}
 */
export function coerceTypedCell(value) {
  const raw = value === null || value === undefined ? '' : String(value);
  const text = raw.trim();
  if (text === '') return { type: 'empty', value: null, raw };
  if (/^(true|false)$/i.test(text)) return { type: 'boolean', value: text.toLowerCase() === 'true', raw };

  let m = ISO_DATE.exec(text);
  if (m && isRealDate(+m[1], +m[2], +m[3])) return { type: 'date', value: text, raw };
  m = SLASH_DATE.exec(text);
  if (m) {
    // Only coerce unambiguous day/month values (one part > 12) to avoid locale guesses.
    const a = +m[1];
    const b = +m[2];
    if (a > 12 && b <= 12 && isRealDate(+m[3], b, a)) return { type: 'date', value: iso(+m[3], b, a), raw };
    if (b > 12 && a <= 12 && isRealDate(+m[3], a, b)) return { type: 'date', value: iso(+m[3], a, b), raw };
  }

  m = PERCENT.exec(text);
  if (m) return { type: 'percent', value: Number(m[1]) / 100, raw };

  m = CURRENCY.exec(text);
  if (m) {
    if (m[6] !== undefined) return { type: 'currency', value: -Number(m[6].replace(/,/g, '')), raw };
    const sign = m[1] === '-' ? -1 : 1;
    return { type: 'currency', value: sign * Number(m[3].replace(/,/g, '') + (m[4] !== undefined ? '.' + m[4] : '')), raw };
  }

  if (NUMBER.test(text)) {
    // Keep long identifiers with leading zeros (e.g. ZIP codes) as text.
    if (/^[+-]?0\d/.test(text)) return { type: 'text', value: text, raw };
    return { type: 'number', value: Number(text.replace(/,/g, '')), raw };
  }
  return { type: 'text', value: text, raw };
}

function iso(y, mo, d) {
  return String(y).padStart(4, '0') + '-' + String(mo).padStart(2, '0') + '-' + String(d).padStart(2, '0');
}

function isRealDate(y, mo, d) {
  if (mo < 1 || mo > 12 || d < 1 || d > 31) return false;
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d;
}

/**
 * Parse a table and return sanitized, typed cells ready for export.
 * Text cells are formula-neutralized; numbers/dates keep their typed values.
 *
 * @param {string} text
 * @param {{ format?: string, header?: boolean, guardNegativeNumbers?: boolean }} [options]
 */
export function sanitizeTable(text, options = {}) {
  const table = parseMarkdownTable(text, options);
  const rows = table.rows.map((row) =>
    row.map((cell) => {
      const typed = coerceTypedCell(cell);
      if (typed.type === 'text') return { ...typed, value: neutralizeFormulaCell(typed.value, options) };
      return typed;
    }),
  );
  return { ...table, typedRows: rows };
}

function csvEscape(value) {
  const text = String(value);
  return /[",\n\r]/.test(text) || /^\s|\s$/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
}

/** Convert parsed table text to formula-safe CSV. */
export function toSafeCsv(text, options = {}) {
  const table = parseMarkdownTable(text, options);
  const lines = [];
  if (table.headers.length) lines.push(table.headers.map((h) => csvEscape(neutralizeFormulaCell(h, options))).join(','));
  for (const row of table.rows) lines.push(row.map((c) => csvEscape(neutralizeFormulaCell(c, options))).join(','));
  return lines.join('\r\n');
}
