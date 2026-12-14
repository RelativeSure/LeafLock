import type { LinkGraph } from './note-links'

export interface Positioned {
  id: string
  x: number
  y: number
}

/**
 * A small force-directed layout: nodes push each other apart, links pull
 * their ends together, and a weak pull keeps everything near the middle.
 * Deterministic (starts on a circle), so the same notes give the same
 * picture. Returns positions inside a width x height box with a margin.
 */
export function layoutGraph(
  graph: LinkGraph,
  width: number,
  height: number,
  iterations = 300
): Positioned[] {
  const n = graph.nodes.length
  if (n === 0) return []
  const index = new Map(graph.nodes.map((node, i) => [node.id, i]))
  const x = new Float64Array(n)
  const y = new Float64Array(n)
  for (let i = 0; i < n; i++) {
    const angle = (2 * Math.PI * i) / n
    x[i] = Math.cos(angle) * 100
    y[i] = Math.sin(angle) * 100
  }
  const edges = graph.edges
    .map((e) => [index.get(e.source), index.get(e.target)] as const)
    .filter((e): e is readonly [number, number] => e[0] !== undefined && e[1] !== undefined)

  const ideal = 60
  for (let step = 0; step < iterations; step++) {
    const fx = new Float64Array(n)
    const fy = new Float64Array(n)
    for (let i = 0; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        const dx = x[i] - x[j]
        const dy = y[i] - y[j]
        const d2 = Math.max(dx * dx + dy * dy, 1)
        const f = (ideal * ideal) / d2
        fx[i] += dx * f
        fy[i] += dy * f
        fx[j] -= dx * f
        fy[j] -= dy * f
      }
    }
    for (const [a, b] of edges) {
      const dx = x[b] - x[a]
      const dy = y[b] - y[a]
      const d = Math.max(Math.hypot(dx, dy), 1)
      const f = (d - ideal) / d / 2
      fx[a] += dx * f
      fy[a] += dy * f
      fx[b] -= dx * f
      fy[b] -= dy * f
    }
    const cool = 1 - step / iterations
    for (let i = 0; i < n; i++) {
      fx[i] -= x[i] * 0.02
      fy[i] -= y[i] * 0.02
      const len = Math.hypot(fx[i], fy[i])
      const max = 10 * cool + 0.5
      const scale = len > max ? max / len : 1
      x[i] += fx[i] * scale
      y[i] += fy[i] * scale
    }
  }

  // Fit into the box
  const margin = 40
  let minX = Infinity
  let maxX = -Infinity
  let minY = Infinity
  let maxY = -Infinity
  for (let i = 0; i < n; i++) {
    minX = Math.min(minX, x[i])
    maxX = Math.max(maxX, x[i])
    minY = Math.min(minY, y[i])
    maxY = Math.max(maxY, y[i])
  }
  const spanX = Math.max(maxX - minX, 1)
  const spanY = Math.max(maxY - minY, 1)
  const scale = Math.min((width - 2 * margin) / spanX, (height - 2 * margin) / spanY, 3)
  const offX = (width - spanX * scale) / 2
  const offY = (height - spanY * scale) / 2
  return graph.nodes.map((node, i) => ({
    id: node.id,
    x: n === 1 ? width / 2 : offX + (x[i] - minX) * scale,
    y: n === 1 ? height / 2 : offY + (y[i] - minY) * scale,
  }))
}
