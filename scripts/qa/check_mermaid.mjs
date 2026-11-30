// Parse every mermaid block in a Markdown file with the OFFICIAL mermaid
// parser, so a diagram that would fail to render on GitHub is caught here
// instead of there.
//
// Usage: node scripts/qa/check_mermaid.mjs <file.md>

import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { join } from 'node:path'

const parserPath = process.argv[3]
const file = process.argv[2]
if (!file) {
  console.error('usage: node scripts/qa/check_mermaid.mjs <file.md> [parser.mjs]')
  process.exit(2)
}

const parserModule = await import(
  pathToFileURL(parserPath ?? join(process.cwd(), '_build/qa/mermaid/pkg/package/dist/mermaid-parser.core.mjs')).href
)
const { parse } = parserModule

const text = readFileSync(file, 'utf8')
const blocks = []
const re = /```mermaid\n([\s\S]*?)```/g
let m
while ((m = re.exec(text)) !== null) {
  blocks.push(m[1])
}

if (blocks.length === 0) {
  console.log('no mermaid blocks found')
  process.exit(0)
}

let failed = 0
blocks.forEach((block, i) => {
  try {
    parse('mermaid', block)
    console.log(`block ${i + 1}: OK (${block.split('\n').length} lines)`)
  } catch (err) {
    failed += 1
    console.log(`block ${i + 1}: FAILED`)
    console.log(String(err && err.message ? err.message : err).split('\n').slice(0, 8).join('\n'))
  }
})

console.log(`${blocks.length - failed}/${blocks.length} mermaid block(s) parsed`)
process.exit(failed === 0 ? 0 : 1)
