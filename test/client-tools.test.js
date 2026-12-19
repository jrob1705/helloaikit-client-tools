import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  REDACTION_KINDS,
  coerceTypedCell,
  detectTableFormat,
  diffLines,
  diffWords,
  formatDiffMarkdown,
  luhnValid,
  neutralizeFormulaCell,
  parseDelimited,
  parseMarkdownTable,
  redactSensitiveText,
  restoreRedactedText,
  sanitizeTable,
  summarizeDiff,
  toSafeCsv,
} from '../src/index.js';

// ---------------------------------------------------------------- redactor
test('redactor: replaces email, phone, card, IP and key with numbered placeholders', () => {
  const input = [
    'Contact jane.doe@example.com or call (514) 555-0199.',
    'Card 4111 1111 1111 1111, server 192.168.0.1.',
    'api_key = sk-abcdefghijklmnopqrstuvwx',
  ].join('\n');
  const result = redactSensitiveText(input);
  assert.equal(
    result.text,
    ['Contact [EMAIL_1] or call [PHONE_1].', 'Card [CARD_1], server [IP_1].', 'api_key = [KEY_1]'].join('\n'),
  );
  assert.equal(result.map['[EMAIL_1]'], 'jane.doe@example.com');
  assert.equal(result.map['[PHONE_1]'], '(514) 555-0199');
  assert.equal(result.map['[CARD_1]'], '4111 1111 1111 1111');
  assert.equal(result.map['[IP_1]'], '192.168.0.1');
  assert.equal(result.map['[KEY_1]'], 'sk-abcdefghijklmnopqrstuvwx');
  assert.equal(result.count, 5);
});

test('redactor: numbers distinct values and reuses placeholders for repeats', () => {
  const result = redactSensitiveText('a@example.com b@example.com a@example.com A@example.com');
  assert.equal(result.text, '[EMAIL_1] [EMAIL_2] [EMAIL_1] [EMAIL_3]');
  assert.deepEqual(result.findings[0], { placeholder: '[EMAIL_1]', kind: 'EMAIL', count: 2 });
});

test('redactor: restore map round-trips exactly, including $ characters', () => {
  const input = 'Mail me at $user@example.com or +1 613 555 0142. password: pa$$word!';
  const { text, map } = redactSensitiveText(input);
  assert.ok(!text.includes('example.com'));
  assert.equal(restoreRedactedText(text, map), input);
});

test('redactor: restore leaves unknown placeholders untouched', () => {
  assert.equal(restoreRedactedText('[EMAIL_1] [EMAIL_9]', { '[EMAIL_1]': 'x@example.com' }), 'x@example.com [EMAIL_9]');
  assert.equal(restoreRedactedText(null, null), '');
});

test('redactor: does not flag non-Luhn long numbers as cards', () => {
  assert.equal(luhnValid('4111111111111111'), true);
  assert.equal(luhnValid('4111111111111112'), false);
  const result = redactSensitiveText('Order 1234567890123456 shipped');
  assert.equal(result.text, 'Order 1234567890123456 shipped');
});

test('redactor: detects IPv6, JWTs, GitHub tokens and private key blocks', () => {
  const pem = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----';
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N';
  const result = redactSensitiveText(`host 2001:db8::1 token ${jwt} gh ${'ghp_' + 'a'.repeat(36)}\n${pem}`);
  assert.ok(result.text.includes('[IP_1]'), result.text);
  assert.equal(result.text.includes(jwt), false);
  assert.equal(result.text.includes('ghp_'), false);
  assert.equal(result.text.includes('BEGIN PRIVATE KEY'), false);
  assert.equal(restoreRedactedText(result.text, result.map).includes(pem), true);
});

test('redactor: labelled secrets keep the label and redact only the value', () => {
  const result = redactSensitiveText('Password: hunter2secret');
  assert.equal(result.text, 'Password: [KEY_1]');
  assert.equal(result.map['[KEY_1]'], 'hunter2secret');
});

test('redactor: custom terms become [TERM_n], case-insensitively and literally', () => {
  const result = redactSensitiveText('Ask Marie Tremblay (marie t.?) about order 1.2', { customTerms: ['Marie Tremblay', '1.2', ''] });
  assert.equal(result.text, 'Ask [TERM_1] (marie t.?) about order [TERM_2]');
  assert.equal(result.map['[TERM_1]'], 'Marie Tremblay');
});

test('redactor: kinds option limits which detectors run', () => {
  assert.deepEqual([...REDACTION_KINDS], ['KEY', 'CARD', 'EMAIL', 'IP', 'PHONE']);
  const result = redactSensitiveText('jane@example.com 10.0.0.1', { kinds: ['EMAIL'] });
  assert.equal(result.text, '[EMAIL_1] 10.0.0.1');
});

test('redactor: empty and non-string input are safe', () => {
  assert.deepEqual(redactSensitiveText(''), { text: '', map: {}, findings: [], count: 0 });
  assert.equal(redactSensitiveText(undefined).text, '');
});

test('redactor: invalid IPv4 octets are not treated as IP addresses', () => {
  assert.equal(redactSensitiveText('version 999.999.999.999').text, 'version 999.999.999.999');
});

// ---------------------------------------------------------------- tables
test('tables: parses a Markdown table with alignment row', () => {
  const md = ['| Item | Qty | Price |', '| :--- | :---: | ---: |', '| Apples | 3 | $2.50 |', '| Pears \\| Plums | 1 | $4.00 |'].join('\n');
  const table = parseMarkdownTable(md);
  assert.equal(table.format, 'markdown');
  assert.deepEqual(table.headers, ['Item', 'Qty', 'Price']);
  assert.deepEqual(table.alignments, ['left', 'center', 'right']);
  assert.deepEqual(table.rows, [['Apples', '3', '$2.50'], ['Pears | Plums', '1', '$4.00']]);
  assert.equal(table.columnCount, 3);
});

test('tables: pads ragged rows to a rectangle', () => {
  const table = parseMarkdownTable('| A | B | C |\n| --- | --- | --- |\n| 1 | 2 |\n| 3 | 4 | 5 | 6 |');
  assert.deepEqual(table.headers, ['A', 'B', 'C', '']);
  assert.deepEqual(table.rows, [['1', '2', '', ''], ['3', '4', '5', '6']]);
});

test('tables: parses TSV and detects format', () => {
  const tsv = 'Name\tCity\nAna\tGatineau\nLeo\tOttawa';
  assert.equal(detectTableFormat(tsv), 'tsv');
  const table = parseMarkdownTable(tsv);
  assert.equal(table.format, 'tsv');
  assert.deepEqual(table.headers, ['Name', 'City']);
  assert.deepEqual(table.rows, [['Ana', 'Gatineau'], ['Leo', 'Ottawa']]);
});

test('tables: parses CSV with quotes, escaped quotes, commas and newlines', () => {
  const csv = 'Name,Note\r\n"Doe, Jane","Said ""hi"""\r\n"Multi\nline",ok';
  assert.equal(detectTableFormat(csv), 'csv');
  assert.deepEqual(parseDelimited(csv), [['Name', 'Note'], ['Doe, Jane', 'Said "hi"'], ['Multi\nline', 'ok']]);
  const table = parseMarkdownTable(csv);
  assert.deepEqual(table.headers, ['Name', 'Note']);
  assert.deepEqual(table.rows, [['Doe, Jane', 'Said "hi"'], ['Multi\nline', 'ok']]);
});

test('tables: header:false keeps every row as data', () => {
  const table = parseMarkdownTable('a,b\nc,d', { format: 'csv', header: false });
  assert.deepEqual(table.headers, []);
  assert.deepEqual(table.rows, [['a', 'b'], ['c', 'd']]);
});

test('tables: neutralizeFormulaCell guards =, +, -, @, tab and CR prefixes', () => {
  assert.equal(neutralizeFormulaCell('=SUM(A1:A3)'), "'=SUM(A1:A3)");
  assert.equal(neutralizeFormulaCell('+cmd|calc'), "'+cmd|calc");
  assert.equal(neutralizeFormulaCell('-2+3+cmd|calc'), "'-2+3+cmd|calc");
  assert.equal(neutralizeFormulaCell('@SUM(1)'), "'@SUM(1)");
  assert.equal(neutralizeFormulaCell('\t=1+1'), "'\t=1+1");
  assert.equal(neutralizeFormulaCell('\r=1+1'), "'\r=1+1");
  assert.equal(neutralizeFormulaCell('plain text'), 'plain text');
  assert.equal(neutralizeFormulaCell(''), '');
  assert.equal(neutralizeFormulaCell(null), '');
});

test('tables: plain negative and positive numbers stay numeric unless guarded', () => {
  assert.equal(neutralizeFormulaCell('-12.5'), '-12.5');
  assert.equal(neutralizeFormulaCell('+7'), '+7');
  assert.equal(neutralizeFormulaCell('-12.5', { guardNegativeNumbers: true }), "'-12.5");
});

test('tables: coerceTypedCell detects numbers, currency, percent, dates, booleans', () => {
  assert.deepEqual(coerceTypedCell('1,234.50'), { type: 'number', value: 1234.5, raw: '1,234.50' });
  assert.deepEqual(coerceTypedCell('-3'), { type: 'number', value: -3, raw: '-3' });
  assert.equal(coerceTypedCell('01234').type, 'text');
  assert.deepEqual(coerceTypedCell('$1,200.00'), { type: 'currency', value: 1200, raw: '$1,200.00' });
  assert.equal(coerceTypedCell('€45').value, 45);
  assert.equal(coerceTypedCell('$(12.50)').value, -12.5);
  assert.equal(coerceTypedCell('12.5%').type, 'percent');
  assert.equal(coerceTypedCell('12.5%').value, 0.125);
  assert.deepEqual(coerceTypedCell('2026-12-19'), { type: 'date', value: '2026-12-19', raw: '2026-12-19' });
  assert.equal(coerceTypedCell('2026-02-30').type, 'text');
  assert.equal(coerceTypedCell('19/12/2026').value, '2026-12-19');
  assert.equal(coerceTypedCell('12/19/2026').value, '2026-12-19');
  assert.equal(coerceTypedCell('05/06/2026').type, 'text');
  assert.deepEqual(coerceTypedCell('TRUE'), { type: 'boolean', value: true, raw: 'TRUE' });
  assert.deepEqual(coerceTypedCell('  '), { type: 'empty', value: null, raw: '  ' });
  assert.equal(coerceTypedCell('Hello').type, 'text');
});

test('tables: sanitizeTable types cells and neutralizes text formulas', () => {
  const result = sanitizeTable('| Name | Amount |\n| --- | --- |\n| =HYPERLINK("http://x") | -4 |\n| Rent | $900 |');
  assert.equal(result.typedRows[0][0].type, 'text');
  assert.equal(result.typedRows[0][0].value, `'=HYPERLINK("http://x")`);
  assert.deepEqual([result.typedRows[0][1].type, result.typedRows[0][1].value], ['number', -4]);
  assert.deepEqual([result.typedRows[1][1].type, result.typedRows[1][1].value], ['currency', 900]);
});

test('tables: toSafeCsv emits formula-safe, quoted CSV', () => {
  const csv = toSafeCsv('| Name | Note |\n| --- | --- |\n| =1+1 | "quoted", yes |');
  assert.equal(csv, 'Name,Note\r\n\'=1+1,"""quoted"", yes"');
});

// ---------------------------------------------------------------- diff
test('diff: diffLines reports added, removed and unchanged lines with numbers', () => {
  const ops = diffLines('one\ntwo\nthree\n', 'one\n2\nthree\nfour');
  assert.deepEqual(
    ops.map((o) => [o.type, o.value]),
    [['equal', 'one'], ['removed', 'two'], ['added', '2'], ['equal', 'three'], ['added', 'four']],
  );
  assert.equal(ops[0].oldLine, 1);
  assert.equal(ops[4].newLine, 4);
});

test('diff: ignoreWhitespace and ignoreCase options', () => {
  assert.equal(summarizeDiff('Hello   world', 'hello world').identical, false);
  assert.equal(summarizeDiff('Hello   world', 'hello world', { ignoreWhitespace: true, ignoreCase: true }).identical, true);
});

test('diff: diffWords marks word-level changes', () => {
  const ops = diffWords('the quick brown fox', 'the slow brown fox');
  assert.deepEqual(ops.filter((o) => o.type === 'removed').map((o) => o.value), ['quick']);
  assert.deepEqual(ops.filter((o) => o.type === 'added').map((o) => o.value), ['slow']);
  assert.equal(ops.filter((o) => o.type === 'equal').map((o) => o.value).join(''), 'the  brown fox');
});

test('diff: summarizeDiff counts lines and words', () => {
  const s = summarizeDiff('alpha beta\ngamma', 'alpha beta delta\ngamma\nepsilon');
  assert.equal(s.linesAdded, 2);
  assert.equal(s.linesRemoved, 1);
  assert.equal(s.linesUnchanged, 1);
  assert.equal(s.wordsAdded, 2);
  assert.equal(s.wordsRemoved, 0);
  assert.equal(s.originalWords, 3);
  assert.equal(s.revisedWords, 5);
  assert.equal(s.identical, false);
  const same = summarizeDiff('same', 'same');
  assert.equal(same.identical, true);
  assert.equal(same.similarity, 1);
  assert.equal(summarizeDiff('', '').identical, true);
});

test('diff: formatDiffMarkdown builds a summary table and diff block', () => {
  const md = formatDiffMarkdown('keep\nold line', 'keep\nnew line', { title: 'Draft check' });
  assert.ok(md.startsWith('# Draft check\n'));
  assert.ok(md.includes('| Lines added | 1 |'));
  assert.ok(md.includes('| Lines removed | 1 |'));
  assert.ok(md.includes('```diff\n  keep\n- old line\n+ new line\n```'));
  const identical = formatDiffMarkdown('x', 'x');
  assert.ok(identical.includes('No differences found.'));
  const ticks = formatDiffMarkdown('```js', '```ts');
  assert.ok(ticks.includes('````diff'));
});
