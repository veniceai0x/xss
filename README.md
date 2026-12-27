# xss-static

Passive static analysis for likely XSS parameter data flows.

The analyzer reads source files locally. It does not send network requests, crawl websites, or execute payloads.

## Usage

```bash
python3 -m xss_static.cli ./src --json
```

The initial analyzer inventories named HTML form controls, including hidden inputs. Source-code data-flow analysis is implemented on the task branch.

## Tests

```bash
python3 -m unittest discover -s tests -v
```
