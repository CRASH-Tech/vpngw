import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router'
import { loadSession, session } from '@/api/session'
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

// The panel lives under /admin/ (internal/ui.Panel); the portal and the
// sign-in page are at the root, without the sidebar.
export const router = createRouter({
  history: createWebHistory('/'),
  scrollBehavior: (to, from, saved) => saved ?? (to.path !== from.path ? { top: 0 } : undefined),
  routes: [
    { path: '/login', name: 'login', component: () => import('@/views/LoginView.vue'), meta: { public: true, title: 'Sign in' } },
    { path: '/login/local', name: 'login-local', component: () => import('@/views/LoginView.vue'), meta: { public: true, title: 'Sign in' } },
    { path: '/', name: 'portal', component: () => import('@/views/PortalView.vue'), meta: { title: 'My VPN' } },
    { path: '/denied', name: 'denied', component: () => import('@/views/DeniedView.vue'), meta: { title: 'No access' } },
    {
      path: '/admin',
      component: () => import('@/views/ShellView.vue'),
      meta: { admin: true },
      children: [...pages, ...details, { path: ':rest(.*)*', name: 'not-found', component: () => import('@/views/NotFoundView.vue') }],
    },
    { path: '/:rest(.*)*', name: 'lost', component: () => import('@/views/LostView.vue'), meta: { public: true, title: 'Not found' } },
  ],
})

// Who is signed in is asked once, before the first page. The sign-in page
// is open to all; the portal needs a session (and user VPN: without it the
// panel is the site); the panel needs an admin.
router.beforeEach(async (to) => {
  if (!session.info) {
    try {
      await loadSession()
    } catch (err) {
      session.error = err instanceof Error ? err.message : String(err)
      return true
    }
  }
  if (to.meta.public) return true
  if (!session.info?.signed_in) return { name: 'login', query: { return: to.fullPath } }
  if (to.matched.some((r) => r.meta.admin) && !session.info.admin) return { name: 'denied' }
  if (to.name === 'portal' && !session.info.vpn) return { name: 'home' }
  return true
})

router.afterEach((to) => {
  const node = session.info?.node ?? 'vpngw'
  const what = to.params.name ?? to.params.ip ?? to.meta.title
  document.title = what ? `${what} · ${node}` : node
})
