# xsscheck

Audit code text for the cross-site scripting sinks that ship silently:
`innerHTML` assignment, `document.write` with an argument, `eval` / `new
Function`, React's `dangerouslySetInnerHTML` with no sanitizer in the file,
jQuery `.html(variable)`, URL/query data concatenated into markup, and template
literals interpolated straight into the DOM.

## Run

Node 20+, no dependencies:

```sh
node bin/xsscheck.js check <file>
node bin/xsscheck.js check <file> --json --fail-on-high
node bin/xsscheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| X001 | high | `.innerHTML =` on a line with no escape/sanitize/DOMPurify/textContent mention |
| X002 | high | `document.write(` / `writeln(` with an argument |
| X003 | high | `eval(` or `new Function(` |
| X004 | high | `dangerouslySetInnerHTML` while the file never mentions DOMPurify/sanitizer |
| X005 | medium | `.html(` followed by an identifier char (a variable, not a quoted literal) |
| X006 | medium | `location.search/hash/href` or `URLSearchParams` on the same line as a `+`/template/DOM sink |
| X007 | low | backtick `${...}` template on the same line as `innerHTML`/`html(`/`write`/`insertAdjacentHTML` |
| X008 | low | file declares itself an example (`EXAMPLE ONLY`, `DO NOT USE`, `SAMPLE XSS`, …) |

X005 deliberately matches `.html(` + identifier-start instead of "not a quote":
string concatenation like `.html('<b>' + x)` still reaches the DOM as markup and
is worth a look. X006/X007 are single-line rules — a query value read on one
line and sunk three lines later is invisible here.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/xsscheck.js check examples/clean.js
xsscheck xsscheck/report/v1 lines=6
score=100 high=0 medium=0 low=0 pass=true
no findings

$ node bin/xsscheck.js check examples/sloppy.js
score=61 high=3 medium=1 low=2 pass=false
HIGH   X001 lines 2, 6 — innerHTML with query data, template literal
HIGH   X002 line 3 — document.write with a variable
HIGH   X003 line 4 — eval on a string
MEDIUM X005 line 5 — .html(userComment)
LOW    X007 line 6 — template literal into innerHTML
LOW    X008 file declares itself an example
```

## Tests

```sh
npm test
```

14 tests cover each rule's firing and non-firing case (sanitized lines stay
silent, quoted `.html('<b> static')` stays silent, DOMPurify-nearby
`dangerouslySetInnerHTML` stays silent), multi-finding aggregation, scoring and
formatting. All passed first green run after a rewrite: the first draft's X005
character class (`[^)'"]`) carried bytes that defeated both node and exact-match
editing, so the rule was rewritten as `.html(` + identifier-start and the
single-line X006 test was made honestly single-line.

## Limits

- Reads text only; no data-flow analysis. A variable escaped three functions
  away reads as unguarded, and a nearby `sanitize` mention may not cover the
  actual sink line.
- Single-line rules: X006/X007 only fire when source and sink share a line.
- Name-based: a sink behind a wrapper (`setHTML`, `render`) is invisible.
- A clean report means no obvious unguarded sink was found, not "not
  exploitable".

## License

MIT
