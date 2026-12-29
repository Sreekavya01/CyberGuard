export function threatDetailPath(threat) {
  if (!threat || threat.id == null || String(threat.id).trim() === '') throw new Error('A threat record with an id is required')
  return `/threat/${encodeURIComponent(String(threat.id))}`
}
