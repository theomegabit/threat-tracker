import SectionForm from './SectionForm'

/**
 * SessionPolicy edits auth.* (design §4.3) through its own route: the generic
 * settings API refuses the auth section. Saving needs a re-authentication in
 * the last 5 minutes (the button above), and the auth service reads the policy
 * when web starts, so every change applies after a restart.
 */
export default function SessionPolicy() {
  return <SectionForm section="session-policy" title="Session policy"
    intro="Sign-in rules for every account. Saving needs a re-authentication in the last 5 minutes (use Re-authenticate above first)."
    restartNote="Every change here applies after web restarts (make up)." />
}
