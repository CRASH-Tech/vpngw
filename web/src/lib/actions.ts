import { ApiError, toLogin } from '@/api/client'
import { confirmAction, type Confirmation } from './confirm'
import { notify } from './notify'

// act runs an admin action after the person confirms it, says how it went,
// and offers to sign in again when the action needs a recent sign-in.
// It resolves true when the action was done.
export async function act(ask: Confirmation | null, run: () => Promise<{ message?: string } | unknown>): Promise<boolean> {
  if (ask && !(await confirmAction(ask))) return false
  try {
    const res = (await run()) as { message?: string } | undefined
    if (res?.message) notify(res.message)
    return true
  } catch (err) {
    if (err instanceof ApiError && err.reauth) {
      const again = await confirmAction({
        title: 'Sign in again',
        detail: 'Admin actions need a recent sign-in. After it you come back to this page; do the action once more.',
        action: 'Sign in',
      })
      if (again) toLogin('/login?prompt=login')
      return false
    }
    notify(err instanceof Error ? err.message : String(err), true)
    return false
  }
}
