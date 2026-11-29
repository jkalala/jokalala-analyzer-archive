/**
 * Iterative (non-recursive, to avoid stack overflow on deep/adversarial call
 * graphs) Tarjan strongly-connected-components over the caller->callee
 * adjacency, returned in reverse-topological order (callees' SCCs before
 * callers' — i.e. bottom-up), which is exactly the order summary-builder.ts
 * needs to process functions in.
 */
import type { CallGraph, CallGraphEdge, FunctionId } from './types'

interface Frame {
  nodeId: FunctionId
  edgeIndex: number
}

export function computeSCCs(graph: CallGraph): FunctionId[][] {
  const nodeIds = Array.from(graph.nodes.keys())
  // external-unknown nodes referenced only as call targets (never discovered
  // as a real function) still need a trivial single-node SCC so summary
  // computation can uniformly treat "no summary available" for them.
  const allIds = new Set(nodeIds)
  for (const edges of graph.edgesByCaller.values()) {
    for (const e of edges) allIds.add(e.calleeId)
  }

  const index = new Map<FunctionId, number>()
  const lowlink = new Map<FunctionId, number>()
  const onStack = new Set<FunctionId>()
  const stack: FunctionId[] = []
  const sccs: FunctionId[][] = []
  let counter = 0

  const successors = (id: FunctionId): FunctionId[] =>
    (graph.edgesByCaller.get(id) ?? []).map((e: CallGraphEdge) => e.calleeId)

  for (const start of allIds) {
    if (index.has(start)) continue

    // Iterative Tarjan using an explicit work stack of {nodeId, edgeIndex}.
    const work: Frame[] = [{ nodeId: start, edgeIndex: 0 }]
    index.set(start, counter)
    lowlink.set(start, counter)
    counter++
    stack.push(start)
    onStack.add(start)

    while (work.length > 0) {
      const frame = work[work.length - 1]
      const succs = successors(frame.nodeId)

      if (frame.edgeIndex < succs.length) {
        const next = succs[frame.edgeIndex]
        frame.edgeIndex++

        if (!index.has(next)) {
          index.set(next, counter)
          lowlink.set(next, counter)
          counter++
          stack.push(next)
          onStack.add(next)
          work.push({ nodeId: next, edgeIndex: 0 })
        } else if (onStack.has(next)) {
          lowlink.set(
            frame.nodeId,
            Math.min(lowlink.get(frame.nodeId)!, index.get(next)!)
          )
        }
      } else {
        work.pop()
        if (work.length > 0) {
          const parent = work[work.length - 1]
          lowlink.set(
            parent.nodeId,
            Math.min(lowlink.get(parent.nodeId)!, lowlink.get(frame.nodeId)!)
          )
        }
        if (lowlink.get(frame.nodeId) === index.get(frame.nodeId)) {
          const component: FunctionId[] = []
          let member: FunctionId
          do {
            member = stack.pop()!
            onStack.delete(member)
            component.push(member)
          } while (member !== frame.nodeId)
          sccs.push(component)
        }
      }
    }
  }

  // Tarjan naturally yields SCCs in reverse-topological order already
  // (a component is finished/popped only once every successor's component
  // has been finished), which is exactly the bottom-up order we want.
  return sccs
}
