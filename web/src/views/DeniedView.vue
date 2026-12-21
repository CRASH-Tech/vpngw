<script setup lang="ts">
import { session, signOut } from '@/api/session'
</script>

<template>
  <div class="flex min-h-screen items-center justify-center p-6">
    <div class="card max-w-md space-y-3 p-6 text-sm">
      <h1 class="text-lg font-semibold">No access to the admin panel</h1>
      <p class="text-slate-600 dark:text-slate-300">You are signed in as {{ session.info?.username }}, who is not an administrator of {{ session.info?.node }}.</p>
      <div class="flex gap-2">
        <RouterLink v-if="session.info?.vpn" :to="{ name: 'portal' }" class="btn-secondary">My VPN</RouterLink>
        <button type="button" class="btn-secondary" @click="signOut">Sign out</button>
      </div>
    </div>
  </div>
</template>
