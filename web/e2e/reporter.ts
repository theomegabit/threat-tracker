import type { Reporter, TestCase, TestResult } from '@playwright/test/reporter'
// Do not print request bodies, browser state or assertion diagnostics: these
// can contain setup/CSRF tokens and WebAuthn challenges.
export default class SafeReporter implements Reporter {
  onStdOut(chunk: string | Buffer) { process.stdout.write(chunk) }
  onTestEnd(_test: TestCase, result: TestResult) { if (result.status !== 'passed' && !result.stdout.some(chunk => String(chunk).includes('FAIL '))) process.stdout.write('FAIL browser contract completed\n') }
}
