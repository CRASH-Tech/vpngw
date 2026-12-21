<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import PageHeader from '@/components/PageHeader.vue'
import Icon from '@/components/Icon.vue'
import { navItems } from '@/lib/nav'

// A page not built in this UI yet: what it will hold, and the classic page
// that has it for now.
const route = useRoute()
const item = computed(() => navItems.find((i) => i.route === route.name))
</script>

<template>
  <PageHeader :title="item?.title ?? ''" :subtitle="item?.about" />
  <div class="card flex flex-col items-start gap-3 p-6 text-sm">
    <p class="text-slate-600 dark:text-slate-300">This page has not moved to the new panel yet.</p>
    <a v-if="item?.classic" :href="item.classic" class="btn-secondary"><Icon name="external" class="!h-4 !w-4" />Open it in the classic panel</a>
  </div>
</template>
