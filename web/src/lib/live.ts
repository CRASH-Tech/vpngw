import { onBeforeUnmount, onMounted, reactive } from 'vue'
import { stream } from '@/api/client'

// useStream follows an SSE stream of the API while the page is shown.
export function useStream<T>(url: string, event: string) {
  const state = reactive<{ data: T | null; error: string }>({ data: null, error: '' }) as { data: T | null; error: string }
  let stop: (() => void) | null = null
  onMounted(() => {
    stop = stream<T>(
      url,
      event,
      (v) => {
        state.data = v
        state.error = ''
      },
      (msg) => (state.error = msg),
    )
  })
  onBeforeUnmount(() => stop?.())
  return state
}

// usePoll calls load now and every ms while the page is shown; reload()
// calls it at once.
export function usePoll<T>(load: () => Promise<T>, ms: number) {
  const state = reactive<{ data: T | null; error: string; loading: boolean }>({ data: null, error: '', loading: false }) as {
    data: T | null
    error: string
    loading: boolean
  }
  let timer: ReturnType<typeof setInterval> | undefined
  const reload = async () => {
    state.loading = true
    try {
      state.data = await load()
      state.error = ''
    } catch (err) {
      state.error = err instanceof Error ? err.message : String(err)
    } finally {
      state.loading = false
    }
  }
  onMounted(() => {
    void reload()
    if (ms > 0) timer = setInterval(() => void reload(), ms)
  })
  onBeforeUnmount(() => clearInterval(timer))
  return { state, reload }
}
