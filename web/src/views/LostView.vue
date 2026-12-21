<script setup lang="ts">
// A path that is no page: out of the panel, so without the sidebar.
</script>

<template>
  <div class="flex min-h-screen items-center justify-center p-6">
    <div class="card max-w-md space-y-3 p-6 text-sm">
      <h1 class="text-lg font-semibold">Page not found</h1>
      <p class="text-slate-600 dark:text-slate-300">There is no page at this address.</p>
      <RouterLink to="/" class="btn-secondary">My VPN</RouterLink>
    </div>
  </div>
</template>
