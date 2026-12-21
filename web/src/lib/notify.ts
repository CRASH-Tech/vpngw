import { ref } from 'vue'

// Short messages after an action (components/NotifyHost.vue): what was done,
// or why it failed.
export interface Notification {
  id: number
  text: string
  error: boolean
}

export const notifications = ref<Notification[]>([])

let next = 0

export function notify(text: string, error = false, ms = error ? 8000 : 4000) {
  const id = ++next
  notifications.value = [...notifications.value, { id, text, error }]
  setTimeout(() => {
    notifications.value = notifications.value.filter((n) => n.id !== id)
  }, ms)
}
