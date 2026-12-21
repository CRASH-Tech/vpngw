import { computed, type ComputedRef } from 'vue'
import { useRoute, useRouter } from 'vue-router'

// useTab is the open tab of a page, kept in the address (?tab=) so a tab can be
// linked to and Back returns to it. The first tab is the default and leaves
// the query out.
export function useTab(ids: () => string[]): { active: ComputedRef<string>; open: (id: string) => void } {
  const route = useRoute()
  const router = useRouter()
  const active = computed(() => {
    const t = String(route.query.tab ?? '')
    const all = ids()
    return all.includes(t) ? t : (all[0] ?? '')
  })
  const open = (id: string) => {
    void router.replace({ query: { ...route.query, tab: id === ids()[0] ? undefined : id } })
  }
  return { active, open }
}
