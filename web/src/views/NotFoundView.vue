<script setup lang="ts">
import PageHeader from '@/components/PageHeader.vue'
</script>

<template>
  <PageHeader title="Page not found" />
  <RouterLink :to="{ name: 'home' }" class="btn-secondary">Home</RouterLink>
</template>
