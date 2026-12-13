# ssticheck

Audit template code for the shapes behind server-side template
injection: `render_template_string` on built strings, `Template()`
from request input, unescaped EJS/ERB output, Handlebars triple-stash
of input, concatenation into renders, render sources from requests,
probe payloads, and self-declared examples.

## Run

Node 20+, no dependencies:

```sh
node bin/ssticheck.js check <file>
node bin/ssticheck.js check <file> --json --fail-on-high
node bin/ssticheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| S001 | high | `render_template_string(f"...")` / `.format(` / `%` |
| S002 | high | `Template(req...)` / `Template(request...)` |
| S003 | high | `<%- req...%>` unescaped output |
| S004 | medium | `{{{req...}}}` triple-stash |
| S005 | medium | `render(... + req...)` concatenation |
| S006 | medium | `ejs.render(req.query...` / `render(req.body...` |
| S007 | low | `{{7*7}}` / `${7*7}` probe string |
| S008 | low | file declares itself an example |

`#`/`//` comments and `ssticheck:ignore` exempt line-scoped rules.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/ssticheck.js check examples/sloppy.py
score=88 high=1 medium=0 low=1 pass=false
```

## Tests

```sh
npm test
```

15 tests cover each rule's firing and non-firing case (fixed template
renders stay silent, commented lines stay silent), multi-finding
aggregation, scoring and formatting.

## Limits

- Reads text with line-scoped regexes — no template is rendered, no
  expression is evaluated, no server runs.
- Cannot track data flow across assignments, or what sandboxing /
  autoescaping the framework already applies.
- A clean report means no obvious SSTI shape, not "rendering is safe".

## License

MIT
