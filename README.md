# helloaikit-client-tools

Small, zero-dependency JavaScript utilities that run entirely in the browser (or in Node.js 18+):

- **Privacy redaction**: find emails, phone numbers, payment cards, IP addresses and API keys/secrets, replace them with numbered placeholders such as `[EMAIL_1]`, and restore the originals later from a local map.
- **Table sanitization**: parse Markdown, TSV or CSV tables, neutralize spreadsheet formula injection (`=`, `+`, `-`, `@`, tab, carriage return), and detect numbers, currency, percentages, dates and booleans.
- **Text diff**: line and word diffs, a change summary, and a Markdown diff report.

These are the building blocks behind the free browser tools on [HelloAIKit](https://helloaikit.com).

## Privacy guarantee

- **Zero network calls.** No `fetch`, `XMLHttpRequest`, WebSocket or beacon anywhere in `src/`.
- **Zero telemetry.** Nothing is logged, stored or sent.
- **Zero dependencies.** Plain ECMAScript modules; nothing to install.

The restore map produced by `redactSensitiveText` contains the original sensitive values. Keep it in memory on the user's device and never upload it.

## Install

```bash
git clone https://github.com/jrob1705/helloaikit-client-tools.git
cd helloaikit-client-tools
npm test
```

Or copy the files in `src/` straight into your project, or load them in the browser:

```html
<script type="module">
  import { redactSensitiveText } from './helloaikit-client-tools/src/index.js';
</script>
```

## Usage

### Privacy redaction

```js
import { redactSensitiveText, restoreRedactedText } from './src/index.js';

const input = 'Email jane@example.com or call (514) 555-0199. Card 4111 1111 1111 1111.';
const { text, map, findings, count } = redactSensitiveText(input, {
  customTerms: ['Jane Doe'], // optional literal terms, replaced with [TERM_1], [TERM_2], ...
});

console.log(text);
// Email [EMAIL_1] or call [PHONE_1]. Card [CARD_1].

console.log(restoreRedactedText(text, map) === input); // true
```

- Repeated values reuse the same placeholder; distinct values are numbered in order of appearance.
- Card numbers are checked with the Luhn algorithm to avoid flagging arbitrary long numbers.
- Pass `kinds: ['EMAIL', 'PHONE']` to enable only some detectors (`KEY`, `CARD`, `EMAIL`, `IP`, `PHONE`).

> Pattern matching cannot catch every sensitive detail (for example names written in free text). Always review redacted text before sharing it.

### Tables to spreadsheets

```js
import { parseMarkdownTable, neutralizeFormulaCell, coerceTypedCell, toSafeCsv } from './src/index.js';

const md = `| Item | Qty | Price |\n| --- | ---: | ---: |\n| Apples | 3 | $2.50 |\n| =1+1 | -2 | $4.00 |`;

const table = parseMarkdownTable(md); // auto-detects Markdown, TSV or CSV
// table.headers -> ['Item', 'Qty', 'Price']
// table.rows    -> [['Apples', '3', '$2.50'], ['=1+1', '-2', '$4.00']]

neutralizeFormulaCell('=1+1'); // "'=1+1"  (stored as text, not executed)
neutralizeFormulaCell('-2');   // '-2'     (plain negative numbers are kept)

coerceTypedCell('$2.50');      // { type: 'currency', value: 2.5, raw: '$2.50' }
coerceTypedCell('2026-12-19'); // { type: 'date', value: '2026-12-19', raw: '2026-12-19' }

console.log(toSafeCsv(md));
```

### Text diff

```js
import { diffLines, summarizeDiff, formatDiffMarkdown } from './src/index.js';

const before = 'Meeting at 2 pm\nBring notes';
const after = 'Meeting at 3 pm\nBring notes\nSend agenda';

diffLines(before, after);
// [{ type: 'removed', value: 'Meeting at 2 pm', ... }, { type: 'added', value: 'Meeting at 3 pm', ... }, ...]

summarizeDiff(before, after);
// { linesAdded: 2, linesRemoved: 1, wordsAdded: 3, wordsRemoved: 1, identical: false, ... }

console.log(formatDiffMarkdown(before, after, { title: 'Draft check' }));
```

## API

| Module | Exports |
| --- | --- |
| `src/privacy-redactor.js` | `redactSensitiveText`, `restoreRedactedText`, `luhnValid`, `REDACTION_KINDS` |
| `src/table-sanitizer.js` | `parseMarkdownTable`, `parseDelimited`, `detectTableFormat`, `neutralizeFormulaCell`, `coerceTypedCell`, `sanitizeTable`, `toSafeCsv` |
| `src/text-diff.js` | `diffLines`, `diffWords`, `summarizeDiff`, `formatDiffMarkdown` |
| `src/index.js` | Re-exports everything above |

## Try the browser tools

- [HelloAIKit home](https://helloaikit.com)
- [AI Privacy Checker](https://helloaikit.com/tools/ai-privacy-checker/): spot emails, phone numbers and IDs before pasting text into an AI assistant.
- [Table to Excel](https://helloaikit.com/tools/ai-table-to-excel/): turn Markdown or copied tables into Excel, Google Sheets, CSV or XLSX.
- [Text Compare](https://helloaikit.com/tools/text-compare/): compare an original and a revised draft line by line.
- [How we test](https://helloaikit.com/how-we-test/): how HelloAIKit checks its tools.

## License

[MIT](LICENSE) © 2026 Julien Roberge / HelloAIKit
