import { shallowRef } from 'vue'

// One confirmation dialog for the whole UI (components/ConfirmHost.vue).
export interface Confirmation {
  title: string
  detail?: string
  // The confirming button; the title's verb is the usual choice ("Disconnect").
  action?: string
  danger?: boolean
}

export interface PendingConfirmation extends Confirmation {
  resolve: (ok: boolean) => void
}

export const pendingConfirmation = shallowRef<PendingConfirmation | null>(null)

// confirmAction asks and resolves true only when the person confirmed.
export function confirmAction(c: Confirmation): Promise<boolean> {
  pendingConfirmation.value?.resolve(false)
  return new Promise((resolve) => {
    pendingConfirmation.value = { ...c, resolve }
  })
}
