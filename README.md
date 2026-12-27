# xss-static

Passive static analysis for parameter inventories and likely XSS data flows.

The analyzer reads source files locally. It does not send network requests, crawl websites, execute payloads, or claim that a finding is exploitable.

## Features

- Inventories named HTML form controls, including `input type="hidden"` fields.
- Extracts parameters from common JavaScript, TypeScript, Python, PHP, Java, Ruby, and Laravel patterns.
- Tracks simple per-file assignments from request parameters into sinks such as `innerHTML`, `document.write`, `dangerouslySetInnerHTML`, `v-html`, Jinja `|safe`, PHP `echo`, and Java `out.println`.
- Ranks direct flows higher than flows through a local variable.
- Produces text or JSON output.

## Usage

```bash
python3 -m xss_static.cli ./src
python3 -m xss_static.cli ./src --json
```

JSON output contains separate `parameters` and `findings` arrays. Each parameter includes its location, source file, line, and hidden-field status. Findings include a heuristic score, severity, and hidden-field status when the parameter name matches a hidden form field.

## Supported source patterns

- PHP: `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`
- Flask and Django: `request.args`, `request.form`, `request.values`, `request.GET`, `request.POST`, `request.COOKIES`
- Express: `req.query`, `req.body`, `req.params`, `req.cookies`, `req.headers`
- Ruby on Rails: `params[:name]` and `params["name"]`
- Java Spring: `@RequestParam`, `@PathVariable`, `request.getParameter`
- JavaScript and TypeScript: `URLSearchParams`, `URL.searchParams`
- Laravel: `$request->input`

## Limitations

Static extraction is best-effort and cannot guarantee every parameter. The analyzer does not perform cross-file or interprocedural data-flow analysis. Framework output encoding can make a reported flow safe, and a missing finding does not prove that code is safe. Review findings manually.

## Tests

```bash
python3 -m unittest discover -s tests -v
```
