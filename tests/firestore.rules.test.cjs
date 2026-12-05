const fs = require('fs')
const path = require('path')
const { createRequire } = require('module')

// Resolve the test-only dependency from an isolated temporary npm prefix.
const testDependencyRoot = process.env.CYBERGUARD_FIRESTORE_TEST_DEPS
if (!testDependencyRoot) {
  throw new Error('CYBERGUARD_FIRESTORE_TEST_DEPS must point to the isolated test dependency directory.')
}
const requireTestDependency = createRequire(path.join(testDependencyRoot, 'package.json'))
const {
  assertFails,
  assertSucceeds,
  initializeTestEnvironment,
} = requireTestDependency('@firebase/rules-unit-testing')
const { doc, getDoc, setDoc, deleteDoc } = requireTestDependency('firebase/firestore')

const projectId = 'demo-cyberguard-rules'
const rules = fs.readFileSync(path.join(__dirname, '..', 'firestore.rules'), 'utf8')

async function run() {
  const testEnv = await initializeTestEnvironment({
    projectId,
    firestore: {
      host: process.env.FIRESTORE_EMULATOR_HOST?.split(':')[0] || '127.0.0.1',
      port: Number(process.env.FIRESTORE_EMULATOR_HOST?.split(':')[1] || 8080),
      rules,
    },
  })

  try {
    const unauthenticated = testEnv.unauthenticatedContext().firestore()
    const authenticated = testEnv.authenticatedContext('test-user').firestore()
    const threats = doc(unauthenticated, 'threats', 'existing-threat')
    const alerts = doc(unauthenticated, 'alerts', 'existing-alert')
    const authenticatedThreat = doc(authenticated, 'threats', 'new-threat')
    const authenticatedAlert = doc(authenticated, 'alerts', 'new-alert')
    const unknown = doc(authenticated, 'unknown-collection', 'record')

    await testEnv.withSecurityRulesDisabled(async (context) => {
      const adminDb = context.firestore()
      await setDoc(doc(adminDb, 'threats', 'existing-threat'), { category: 'Spam' })
      await setDoc(doc(adminDb, 'alerts', 'existing-alert'), { priority: 'High', read: false })
    })

    const tests = [
      ['Unauthenticated user cannot read threats', () => assertFails(getDoc(threats))],
      ['Unauthenticated user cannot read alerts', () => assertFails(getDoc(alerts))],
      ['Authenticated user can read threats', () => assertSucceeds(getDoc(doc(authenticated, 'threats', 'existing-threat')))],
      ['Authenticated user can read alerts', () => assertSucceeds(getDoc(doc(authenticated, 'alerts', 'existing-alert')))],
      ['Authenticated user cannot create threats directly', () => assertFails(setDoc(authenticatedThreat, { category: 'Spam' }))],
      ['Authenticated user cannot update alerts directly', () => assertFails(setDoc(doc(authenticated, 'alerts', 'existing-alert'), { read: true }, { merge: true }))],
      ['Authenticated user cannot delete records', () => assertFails(deleteDoc(doc(authenticated, 'threats', 'existing-threat')))],
      ['Unknown collections are denied', () => assertFails(getDoc(unknown))],
    ]

    const results = []
    for (const [name, test] of tests) {
      try {
        await test()
        results.push({ name, status: 'PASS' })
      } catch (error) {
        results.push({ name, status: 'FAIL', error: error.message })
      }
    }

    console.log(JSON.stringify({ projectId, results }, null, 2))
    if (results.some((result) => result.status === 'FAIL')) process.exitCode = 1
  } finally {
    await testEnv.cleanup()
  }
}

run().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
