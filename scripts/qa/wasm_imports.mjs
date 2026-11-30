// Read a wasm artifact's IMPORT section and report, per import module, how
// many symbols it asks the host for.
//
// The host contract of a published wasm module is exactly this list: every
// symbol here has to be provided by whoever instantiates the module, and a
// missing one is an instantiation failure rather than a runtime error.
//
// Usage: node scripts/qa/wasm_imports.mjs <artifact.wasm>

import { readFileSync } from 'node:fs'

function readVarUint(bytes, offset) {
  let result = 0
  let shift = 0
  let pos = offset
  for (;;) {
    const byte = bytes[pos++]
    result |= (byte & 0x7f) << shift
    if ((byte & 0x80) === 0) break
    shift += 7
  }
  return [result >>> 0, pos]
}

function readName(bytes, offset) {
  const [len, pos] = readVarUint(bytes, offset)
  return [bytes.toString('utf8', pos, pos + len), pos + len]
}

const path = process.argv[2]
if (!path) {
  console.error('usage: node scripts/qa/wasm_imports.mjs <artifact.wasm>')
  process.exit(2)
}

const bytes = readFileSync(path)
if (bytes.readUInt32LE(0) !== 0x6d736100) {
  console.error('not a wasm artifact')
  process.exit(2)
}

let pos = 8
const byModule = new Map()
let total = 0

while (pos < bytes.length) {
  const sectionId = bytes[pos++]
  const [size, afterSize] = readVarUint(bytes, pos)
  const sectionEnd = afterSize + size
  if (sectionId === 2) {
    // The import section.
    let p = afterSize
    const [count, afterCount] = readVarUint(bytes, p)
    p = afterCount
    for (let i = 0; i < count; i++) {
      const [moduleName, afterModule] = readName(bytes, p)
      const [fieldName, afterField] = readName(bytes, afterModule)
      const kind = bytes[afterField]
      // 0 = function, 1 = table, 2 = memory, 3 = global
      let p2 = afterField + 1
      if (kind === 0) {
        const [, afterType] = readVarUint(bytes, p2)
        p2 = afterType
      } else if (kind === 1) {
        p2 += 1
        const [flags, afterFlags] = readVarUint(bytes, p2)
        p2 = afterFlags
        const [, afterInit] = readVarUint(bytes, p2)
        p2 = afterInit
        if (flags & 1) {
          const [, afterMax] = readVarUint(bytes, p2)
          p2 = afterMax
        }
      } else if (kind === 2) {
        const [flags, afterFlags] = readVarUint(bytes, p2)
        p2 = afterFlags
        const [, afterMin] = readVarUint(bytes, p2)
        p2 = afterMin
        if (flags & 1) {
          const [, afterMax] = readVarUint(bytes, p2)
          p2 = afterMax
        }
      } else if (kind === 3) {
        p2 += 2
      }
      const key = `${moduleName} :: ${fieldName}`
      if (!byModule.has(moduleName)) byModule.set(moduleName, [])
      byModule.get(moduleName).push(fieldName)
      total++
      p = p2
    }
  }
  pos = sectionEnd
}

const rows = [...byModule.entries()]
  .map(([name, symbols]) => [name, symbols.length])
  .sort((a, b) => b[1] - a[1])

for (const [name, count] of rows) {
  console.log(`${count}\t${name}`)
}
console.log(`TOTAL\t${total}`)
