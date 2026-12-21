<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { ApiError } from '@/api/client'
import { me, type LoginState } from '@/api/me'

// Sign in: with the identity provider first, the local administrator under
// it (only that without single sign-on). Says why a sign-in failed, that
// the person signed out, or that an admin action needs a fresh sign-in.
const route = useRoute()
const state = ref<LoginState | null>(null)
const loadError = ref('')
const local = ref(route.name === 'login-local')
const username = ref('')
const password = ref('')
const busy = ref(false)
const formError = ref('')

const ret = computed(() => {
  const r = String(route.query.return ?? '')
  return r.startsWith('/') && !r.startsWith('//') ? r : ''
})
const again = computed(() => route.query.prompt === 'login')
const sso = computed(() => {
  const q = new URLSearchParams()
  if (ret.value) q.set('return', ret.value)
  if (again.value) q.set('prompt', 'login')
  return `/oidc/login${q.size ? `?${q}` : ''}`
})

onMounted(async () => {
  try {
    const s = await me.loginState()
    state.value = s
    if (!s.vpn) local.value = true
    // Signed in already and nothing to say: on to where the person was going.
    if (s.signed_in && !again.value && !s.error && !route.query.signed_out) window.location.replace(ret.value || '/')
  } catch (err) {
    loadError.value = err instanceof Error ? err.message : String(err)
  }
})

async function signIn() {
  busy.value = true
  formError.value = ''
  try {
    const r = await me.localLogin(username.value, password.value, ret.value)
    window.location.assign(r.return)
  } catch (err) {
    formError.value = err instanceof ApiError || err instanceof Error ? err.message : String(err)
    busy.value = false
  }
}
</script>

<template>
  <div class="flex min-h-screen items-center justify-center p-6">
    <div class="card w-full max-w-sm p-6">
      <div class="mb-5 flex items-center gap-3">
        <img src="/favicon.svg" alt="" class="h-8 w-8" />
        <div>
          <h1 class="text-lg font-semibold">Sign in</h1>
          <p class="text-xs text-slate-500">{{ state?.node ?? 'vpngw' }}</p>
        </div>
      </div>

      <p v-if="loadError" class="mb-3 rounded-md bg-red-50 p-3 text-sm text-red-900 dark:bg-red-900/30 dark:text-red-100">vpngw did not answer: {{ loadError }}</p>
      <p v-if="state?.error" class="mb-3 rounded-md bg-red-50 p-3 text-sm text-red-900 dark:bg-red-900/30 dark:text-red-100">{{ state.error }}</p>
      <p v-else-if="route.query.signed_out" class="mb-3 rounded-md bg-emerald-50 p-3 text-sm text-emerald-900 dark:bg-emerald-900/30 dark:text-emerald-100">You have signed out.</p>
      <p v-if="again" class="mb-3 rounded-md bg-sky-50 p-3 text-sm text-sky-900 dark:bg-sky-900/30 dark:text-sky-100">Admin actions need a recent sign-in: sign in again, then do the action once more.</p>

      <template v-if="state">
        <template v-if="state.vpn">
          <p v-if="!state.idp_ok" class="mb-3 rounded-md bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-900/30 dark:text-amber-100">The sign-in service did not answer lately: signing in may fail.</p>
          <p class="mb-3 text-sm text-slate-500">Use your company account.</p>
          <a :href="sso" class="btn-primary w-full justify-center !py-2">Continue with SSO</a>
          <div class="my-4 flex items-center gap-3 text-xs text-slate-400"><span class="h-px flex-1 bg-slate-200 dark:bg-slate-800" />or<span class="h-px flex-1 bg-slate-200 dark:bg-slate-800" /></div>
          <button v-if="!local" type="button" class="w-full text-center text-sm text-slate-500 hover:underline" @click="local = true">Local administrator</button>
        </template>
        <form v-if="local" class="space-y-3" @submit.prevent="signIn">
          <p class="text-sm text-slate-500">{{ state.vpn ? 'The administrator account for when single sign-on is unavailable.' : 'The administrator account.' }}</p>
          <label class="field">
            <span class="font-medium">User name</span>
            <input v-model="username" class="input" name="username" autocomplete="username" required autofocus />
          </label>
          <label class="field">
            <span class="font-medium">Password</span>
            <input v-model="password" class="input" name="password" type="password" autocomplete="current-password" required />
          </label>
          <p v-if="formError" class="text-sm text-red-700 dark:text-red-300">{{ formError }}</p>
          <button type="submit" class="btn-primary w-full justify-center !py-2" :disabled="busy">Sign in</button>
        </form>
      </template>
    </div>
  </div>
</template>
