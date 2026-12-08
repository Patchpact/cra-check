export const HOMEPAGE = 'https://patchpact.com'

const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;')
const width = s => Math.round(String(s).length * 6.6 + 12)

// Score colours follow the dashboard's status palette (success / warning / danger).
export function badgeColor(score) {
  return score >= 80 ? '#067647' : score >= 50 ? '#b54708' : '#b42318'
}

// Patchpact brand: navy label with the bracket-and-check mark, score on a status colour.
export function badgeSvg(score, label = 'CRA readiness') {
  const value = `${score}/100`
  const icon = 14, pad = 6, gap = 5
  const lw = pad + icon + gap + width(label) - 12 + pad + 1, vw = width(value), w = lw + vw
  const tx = pad + icon + gap
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="20" role="img" aria-label="${esc(label)}: ${esc(value)}">
<title>${esc(label)}: ${esc(value)}</title>
<clipPath id="r"><rect width="${w}" height="20" rx="4"/></clipPath>
<g clip-path="url(#r)"><rect width="${lw}" height="20" fill="#0b1b36"/><rect x="${lw}" width="${vw}" height="20" fill="${badgeColor(score)}"/></g>
<g transform="translate(${pad} 3) scale(${icon / 32})" fill="none" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round">
<path d="M11.5 5.5H7.5v21h4M20.5 5.5h4v21h-4" stroke="#ffffff"/><path d="m11.8 16.3 3.1 3.1 5.4-5.7" stroke="#8da2f7"/>
</g>
<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">
<text x="${tx}" y="14">${esc(label)}</text><text x="${lw + vw / 2}" y="14" text-anchor="middle" font-weight="bold">${esc(value)}</text>
</g></svg>
`
}
