// Parse every mermaid block in a Markdown file with the OFFICIAL mermaid
// parser, so a diagram that would fail to render on GitHub is caught here
// instead of there.
//
// Usage: node scripts/qa/check_mermaid.mjs [--parser <parser.mjs>] <file.md> [file.md ...]
//
// The parser path defaults to the vendored copy under _build/qa/mermaid. The
// script is a CHECK, not a build step: when the parser is not there the
// caller says so and skips the check loudly (see scripts/verify.sh).

import { existsSync, readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { join } from 'node:path'

const args = process.argv.slice(2)
let parserPath = null
const files = []
for (let i = 0; i < args.length; i++) {
  const arg = args[i]
  if (arg === '--parser') {
    i += 1
    parserPath = args[i]
  } else if (arg.startsWith('--')) {
    console.error(`unknown option '${arg}'`)
    process.exit(2)
  } else {
    files.push(arg)
  }
}

if (files.length === 0) {
  console.error(
    'usage: node scripts/qa/check_mermaid.mjs [--parser <parser.mjs>] <file.md> [file.md ...]'
  )
  process.exit(2)
}

// The parser is fetched one of two ways, so its default location is a LIST:
// the 2 MB tarball dropped at `_build/qa/mermaid/pkg/`, or the same module
// installed by `npm install --prefix _build/qa/mermaid @mermaid-js/parser`.
// `scripts/verify.sh` already knows both layouts and passes `--parser`; this
// keeps the bare invocation from failing on an install the repository
// documents as correct.
function locateParser() {
  const candidates = [
    join(process.cwd(), '_build/qa/mermaid/pkg/package/dist/mermaid-parser.core.mjs'),
    join(
      process.cwd(),
      '_build/qa/mermaid/node_modules/@mermaid-js/parser/dist/mermaid-parser.core.mjs'
    ),
  ]
  return candidates.find((candidate) => existsSync(candidate)) ?? null
}

const resolvedParser = parserPath ?? locateParser()
if (!resolvedParser) {
  console.error(
    'mermaid parser not found: drop the tarball at _build/qa/mermaid/pkg/, or run ' +
      '`npm install --prefix _build/qa/mermaid @mermaid-js/parser`'
  )
  process.exit(3)
}

const parserModule = await import(pathToFileURL(resolvedParser).href)
const { parse } = parserModule

let failed = 0
let total = 0
for (const file of files) {
  const text = readFileSync(file, 'utf8')
  const blocks = []
  const re = /```mermaid\n([\s\S]*?)```/g
  let m
  while ((m = re.exec(text)) !== null) {
    blocks.push(m[1])
  }
  if (blocks.length === 0) {
    console.log(`${file}: no mermaid blocks found`)
    continue
  }
  let fileFailed = 0
  blocks.forEach((block, i) => {
    total += 1
    try {
      parse('mermaid', block)
      console.log(`${file}: block ${i + 1}: OK (${block.split('\n').length} lines)`)
    } catch (err) {
      fileFailed += 1
      console.log(`${file}: block ${i + 1}: FAILED`)
      console.log(String(err && err.message ? err.message : err).split('\n').slice(0, 8).join('\n'))
    }
  })
  failed += fileFailed
  console.log(`${file}: ${blocks.length - fileFailed}/${blocks.length} mermaid block(s) parsed`)
}

console.log(`${total - failed}/${total} mermaid block(s) parsed`)
process.exit(failed === 0 ? 0 : 1)
