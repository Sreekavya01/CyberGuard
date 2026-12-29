export const EXPERIMENTAL_ENDPOINTS = Object.freeze({
  phishingSpam: '/api/experimental/classify',
  malware: '/api/experimental/malware-classify',
})

export function endpointForExperimentalMode(mode) {
  if (mode === 'malware') return EXPERIMENTAL_ENDPOINTS.malware
  if (mode === 'phishing-spam') return EXPERIMENTAL_ENDPOINTS.phishingSpam
  return [EXPERIMENTAL_ENDPOINTS.malware, EXPERIMENTAL_ENDPOINTS.phishingSpam]
}

export function isValidExperimentalResponse(body, allowedCategories, expectedModelText) {
  return Boolean(body && allowedCategories.includes(body.category) && typeof body.model_name === 'string' && body.model_name.includes(expectedModelText))
}
