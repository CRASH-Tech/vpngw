import { ref, watch } from 'vue'

const KEY = 'vpngw.theme'

function load(): 'dark' | 'light' {
  try {
    return localStorage.getItem(KEY) === 'light' ? 'light' : 'dark'
  } catch {
    return 'dark'
  }
}

// theme is dark by default (like omni); the choice is remembered per browser.
export const theme = ref(load())

function apply(t: string) {
  document.documentElement.classList.toggle('dark', t === 'dark')
}

apply(theme.value)

watch(theme, (t) => {
  apply(t)
  try {
    localStorage.setItem(KEY, t)
  } catch {
    // storage unavailable: the choice lasts for this page only
  }
})
