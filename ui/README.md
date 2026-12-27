# ui

The web UI: Svelte sources, built into four static files that become part of the program.

```sh
npm ci --ignore-scripts
npm run build     # writes dist/, at most 150,000 bytes compressed
npm test          # every page of a real gateway in a real browser
```

- `dist/` is in the repository, so that building the program needs neither Node nor the network. Commit it together with a change of the sources. CI builds it again and compares the content.
- `npm test` needs Node 22 or later, `openssl`, `target/debug/pacod-gate` (build it after `npm run build`), and Chromium, Chrome or Firefox. The variable `BROWSER` names the program of the browser, `PROGRAM` another program, and `PICTURES` a directory for pictures of all pages.
- Text from outside goes through `clean` in `src/lib/text.js`, and into the page only as text. `{@html}`, `innerHTML` and `style` are not allowed; a test looks for them. `test/hostile.json` is also used by the tests in Rust.
- Requests that no person has caused send the header `x-automatic`, so that an open page does not keep a session alive.
