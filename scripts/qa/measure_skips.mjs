// Count the skipped files of a LunaShield JSON report by REASON and, for
// `unregistered-language`, by EXTENSION.  The report is the artefact; this
// script only counts what is in it.
//
// Since the default JSON report no longer carries the full `skipped_files`
// list, the counts come from `skipped_by_reason` / `unregistered_by_extension`
// when present; a report produced with `--list-skipped` is still understood
// and additionally prints example paths.
//
// Usage: node scripts/qa/measure_skips.mjs <LunaShield-<version>-findings.json>
import fs from 'node:fs'

const path = process.argv[2]
if (!path) {
  console.log('usage: node scripts/qa/measure_skips.mjs <LunaShield-<version>-findings.json>')
  process.exit(2)
}
const report = JSON.parse(fs.readFileSync(path, 'utf8'))
const skipped = report.skipped_files ?? []

const reasonOf = (entry) => {
  const m = /^(.*) \(([^()]*)\)$/.exec(entry)
  return m ? [m[1], m[2]] : [entry, '(unknown)']
}
const extOf = (p) => {
  const base = p.split('/').pop()
  const i = base.lastIndexOf('.')
  if (i <= 0) return '(none)'
  return base.slice(i + 1).toLowerCase()
}

const byReason = new Map()
const byExt = new Map()
if (Array.isArray(report.skipped_by_reason)) {
  for (const r of report.skipped_by_reason) byReason.set(r.reason, r.count)
  for (const e of report.unregistered_by_extension ?? []) {
    byExt.set(e.extension, { n: e.count, examples: [] })
  }
}
for (const entry of skipped) {
  const [p, reason] = reasonOf(entry)
  if (!Array.isArray(report.skipped_by_reason)) {
    byReason.set(reason, (byReason.get(reason) ?? 0) + 1)
  }
  if (reason === 'unregistered-language') {
    const e = extOf(p)
    if (!byExt.has(e)) byExt.set(e, { n: 0, examples: [] })
    const g = byExt.get(e)
    if (!Array.isArray(report.unregistered_by_extension)) g.n += 1
    if (g.examples.length < 8) g.examples.push(p)
  }
}

console.log(`skipped files: ${report.stats?.files_skipped ?? skipped.length}`)
console.log(`files scanned: ${report.stats?.files_scanned}`)
console.log('\nby reason:')
for (const [reason, n] of [...byReason.entries()].sort((a, b) => b[1] - a[1])) {
  console.log(`  ${reason.padEnd(24)} ${n}`)
}
console.log('\nunregistered-language by extension:')
for (const [ext, g] of [...byExt.entries()].sort((a, b) => b[1].n - a[1].n || (a[0] < b[0] ? -1 : 1))) {
  console.log(`  ${ext.padEnd(12)} ${String(g.n).padStart(5)}  ${g.examples.join(', ')}`)
}
