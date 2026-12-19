// text-diff.js - browser-local line and word diff with a Markdown report.
// Zero dependencies, zero network calls.

function splitLines(text) {
  const s = String(text ?? '').replace(/\r\n?/g, '\n');
  if (s === '') return [];
  const lines = s.split('\n');
  if (lines[lines.length - 1] === '') lines.pop();
  return lines;
}

function splitWords(text) {
  return String(text ?? '').match(/\s+|[^\s]+/g) ?? [];
}

// Classic LCS dynamic programming; fine for typical pasted documents.
function lcsDiff(a, b, equals = (x, y) => x === y) {
  const n = a.length;
  const m = b.length;
  const table = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      table[i][j] = equals(a[i], b[j]) ? table[i + 1][j + 1] + 1 : Math.max(table[i + 1][j], table[i][j + 1]);
    }
  }
  const ops = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (equals(a[i], b[j])) {
      ops.push({ type: 'equal', value: a[i], oldLine: i + 1, newLine: j + 1 });
      i++;
      j++;
    } else if (table[i + 1][j] >= table[i][j + 1]) {
      ops.push({ type: 'removed', value: a[i], oldLine: i + 1 });
      i++;
    } else {
      ops.push({ type: 'added', value: b[j], newLine: j + 1 });
      j++;
    }
  }
  while (i < n) ops.push({ type: 'removed', value: a[i], oldLine: ++i });
  while (j < m) ops.push({ type: 'added', value: b[j], newLine: ++j });
  return ops;
}

/**
 * Line-by-line diff.
 * @param {string} original
 * @param {string} revised
 * @param {{ ignoreWhitespace?: boolean, ignoreCase?: boolean }} [options]
 * @returns {Array<{type:'equal'|'added'|'removed', value:string, oldLine?:number, newLine?:number}>}
 */
export function diffLines(original, revised, options = {}) {
  const a = splitLines(original);
  const b = splitLines(revised);
  const normalize = (line) => {
    let s = line;
    if (options.ignoreWhitespace) s = s.replace(/\s+/g, ' ').trim();
    if (options.ignoreCase) s = s.toLowerCase();
    return s;
  };
  const ops = lcsDiff(a.map(normalize), b.map(normalize));
  let ai = 0;
  let bi = 0;
  return ops.map((op) => {
    if (op.type === 'equal') return { ...op, value: b[bi++], oldValue: a[ai++] };
    if (op.type === 'removed') return { ...op, value: a[ai++] };
    return { ...op, value: b[bi++] };
  });
}

/**
 * Word-level diff (whitespace preserved as tokens).
 * @returns {Array<{type:'equal'|'added'|'removed', value:string}>}
 */
export function diffWords(original, revised) {
  return lcsDiff(splitWords(original), splitWords(revised)).map(({ type, value }) => ({ type, value }));
}

function countWords(text) {
  return (String(text ?? '').match(/[^\s]+/g) ?? []).length;
}

/**
 * Summarize the differences between two texts.
 * @returns {{ linesAdded:number, linesRemoved:number, linesUnchanged:number, linesChanged:number,
 *   wordsAdded:number, wordsRemoved:number, originalWords:number, revisedWords:number,
 *   originalLines:number, revisedLines:number, identical:boolean, similarity:number }}
 */
export function summarizeDiff(original, revised, options = {}) {
  const lineOps = diffLines(original, revised, options);
  const wordOps = diffWords(original, revised);
  const linesAdded = lineOps.filter((o) => o.type === 'added').length;
  const linesRemoved = lineOps.filter((o) => o.type === 'removed').length;
  const linesUnchanged = lineOps.filter((o) => o.type === 'equal').length;
  const wordsAdded = wordOps.filter((o) => o.type === 'added').reduce((n, o) => n + countWords(o.value), 0);
  const wordsRemoved = wordOps.filter((o) => o.type === 'removed').reduce((n, o) => n + countWords(o.value), 0);
  const total = lineOps.length;
  return {
    linesAdded,
    linesRemoved,
    linesUnchanged,
    linesChanged: Math.min(linesAdded, linesRemoved),
    wordsAdded,
    wordsRemoved,
    originalWords: countWords(original),
    revisedWords: countWords(revised),
    originalLines: splitLines(original).length,
    revisedLines: splitLines(revised).length,
    identical: linesAdded === 0 && linesRemoved === 0,
    similarity: total === 0 ? 1 : Math.round((linesUnchanged / total) * 1000) / 1000,
  };
}

function fenceFor(text) {
  const runs = String(text).match(/`{3,}/g) ?? [];
  const longest = runs.reduce((n, r) => Math.max(n, r.length), 2);
  return '`'.repeat(longest + 1);
}

/**
 * Build a Markdown diff report with a summary table and a unified-style diff block.
 * @param {string} original
 * @param {string} revised
 * @param {{ title?: string, ignoreWhitespace?: boolean, ignoreCase?: boolean }} [options]
 * @returns {string}
 */
export function formatDiffMarkdown(original, revised, options = {}) {
  const summary = summarizeDiff(original, revised, options);
  const ops = diffLines(original, revised, options);
  const body = ops
    .map((op) => (op.type === 'added' ? '+ ' : op.type === 'removed' ? '- ' : '  ') + op.value)
    .join('\n');
  const fence = fenceFor(body);
  const lines = [
    '# ' + (options.title ?? 'Text comparison report'),
    '',
    '| Metric | Count |',
    '| --- | ---: |',
    '| Lines in original | ' + summary.originalLines + ' |',
    '| Lines in revised | ' + summary.revisedLines + ' |',
    '| Lines added | ' + summary.linesAdded + ' |',
    '| Lines removed | ' + summary.linesRemoved + ' |',
    '| Lines unchanged | ' + summary.linesUnchanged + ' |',
    '| Words added | ' + summary.wordsAdded + ' |',
    '| Words removed | ' + summary.wordsRemoved + ' |',
    '| Line similarity | ' + Math.round(summary.similarity * 100) + '% |',
    '',
  ];
  if (summary.identical) {
    lines.push('No differences found.', '');
  } else {
    lines.push(fence + 'diff', body, fence, '');
  }
  return lines.join('\n');
}
