import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router'
import { loadSession, session } from '@/api/session'
import { toLogin } from '@/api/client'
import { navItems } from '@/lib/nav'

// The page of each sidebar item.
const built: Record<string, () => Promise<unknown>> = {
  home: () => import('@/views/HomeView.vue'),
  problems: () => import('@/views/ProblemsView.vue'),
  sessions: () => import('@/views/SessionsView.vue'),
  users: () => import('@/views/UsersView.vue'),
  groups: () => import('@/views/GroupsView.vue'),
  journal: () => import('@/views/JournalView.vue'),
  map: () => import('@/views/MapView.vue'),
  nodes: () => import('@/views/NodesView.vue'),
  links: () => import('@/views/LinksView.vue'),
  networks: () => import('@/views/NetworksView.vue'),
  trace: () => import('@/views/TraceView.vue'),
  services: () => import('@/views/ServicesView.vue'),
  firewall: () => import('@/views/FirewallView.vue'),
  settings: () => import('@/views/SettingsView.vue'),
}

// Pages of one thing, under a page of the sidebar (which stays lit).
const details: RouteRecordRaw[] = [
  { path: 'access/sessions/:ip', name: 'session', component: () => import('@/views/SessionView.vue'), meta: { title: 'Session' } },
  { path: 'access/users/:name', name: 'user', component: () => import('@/views/UserView.vue'), meta: { title: 'User' } },
  { path: 'access/groups/:name', name: 'group', component: () => import('@/views/GroupView.vue'), meta: { title: 'Group' } },
  { path: 'mesh/nodes/:name', name: 'node', component: () => import('@/views/NodeView.vue'), meta: { title: 'Node' } },
  { path: 'settings/configs/:name', name: 'config', component: () => import('@/views/ConfigView.vue'), meta: { title: 'Config' } },
]

for (const i of navItems) if (!built[i.route]) throw new Error(`no page for the sidebar item ${i.route}`)

// Every page of the sidebar.
const pages: RouteRecordRaw[] = navItems.map((i) => ({
  path: i.path.replace(/^\//, ''),
  name: i.route,
  component: built[i.route]!,
  meta: { title: i.title },
}))

export const router = createRouter({
  history: createWebHistory('/ui/'),
  scrollBehavior: (to, from, saved) => saved ?? (to.path !== from.path ? { top: 0 } : undefined),
  routes: [
    { path: '/denied', name: 'denied', component: () => import('@/views/DeniedView.vue') },
    {
      path: '/',
      component: () => import('@/views/ShellView.vue'),
      children: [...pages, ...details, { path: ':rest(.*)*', name: 'not-found', component: () => import('@/views/NotFoundView.vue') }],
    },
  ],
})

// The panel is for admins: who is signed in is asked once, before the first page.
router.beforeEach(async (to) => {
  if (!session.info) {
    try {
      await loadSession()
    } catch (err) {
      session.error = err instanceof Error ? err.message : String(err)
      return true
    }
  }
  if (!session.info?.signed_in) {
    toLogin()
    return false
  }
  if (!session.info.admin && to.name !== 'denied') return { name: 'denied' }
  return true
})

router.afterEach((to) => {
  const node = session.info?.node ?? 'vpngw'
  const what = to.params.name ?? to.params.ip ?? to.meta.title
  document.title = what ? `${what} · ${node}` : node
})
