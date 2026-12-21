<script setup lang="ts">
// Small outline icons from omni (24×24 grid, stroke only).
defineProps<{ name: string }>()

const paths: Record<string, string> = {
  home: 'M3 11l9-7 9 7M5 10v10h5v-6h4v6h5V10',
  clusters: 'M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z',
  machines: 'M4 5h16v5H4zM4 14h16v5H4zM7 7.5h.01M7 16.5h.01',
  images: 'M12 3a9 9 0 100 18 9 9 0 000-18zM12 10a2 2 0 100 4 2 2 0 000-4z',
  registry: 'M12 3l8 4.5v9L12 21l-8-4.5v-9zM4 7.5l8 4.5 8-4.5M12 12v9',
  config: 'M6 3h9l4 4v14H6zM14 3v5h5M9 13h6M9 17h6',
  discovery: 'M12 12m-2 0a2 2 0 104 0 2 2 0 10-4 0M7 7a7 7 0 000 10M17 7a7 7 0 010 10M4.5 4.5a10.5 10.5 0 000 15M19.5 4.5a10.5 10.5 0 010 15',
  hypervisors: 'M3 4h18v6H3zM3 14h18v6H3zM7 7h4M7 17h4M16 7h2M16 17h2',
  environments: 'M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c2.5 2.5 3.5 5.5 3.5 9s-1 6.5-3.5 9c-2.5-2.5-3.5-5.5-3.5-9S9.5 5.5 12 3z',
  templates: 'M5 4h14v16H5zM8 8h8M8 12h8M8 16h5',
  secrets: 'M15 7a4 4 0 11-3.5 6L5 19.5V21H3v-2l6.5-6.5A4 4 0 0115 7zM16 9h.01',
  git: 'M6 3v12M6 15a3 3 0 103 3M18 9a3 3 0 10-3-3M18 9c0 4-6 3-9 6',
  users: 'M12 12a4 4 0 100-8 4 4 0 000 8zM4 21c0-4 4-6 8-6s8 2 8 6',
  shield: 'M12 3l7 3v5c0 5-3 8.5-7 10-4-1.5-7-5-7-10V6zM9 12l2 2 4-4',
  robot: 'M6 8h12v10H6zM12 4v4M9 12h.01M15 12h.01M9 15h6M3 12h3M18 12h3',
  resources: 'M4 6h16M4 12h16M4 18h16',
  import: 'M12 3v12M7 10l5 5 5-5M4 19h16',
  audit: 'M9 4h6v3H9zM6 6h3M15 6h3v15H6V6M9 12h6M9 16h4',
  settings: 'M12 8a4 4 0 100 8 4 4 0 000-8zM12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M4.9 19.1L7 17M17 7l2.1-2.1',
  tools: 'M14.5 6.5l3-3 3 3-3 3M17.5 3.5L9 12M4 20l6-6M10 14l-6 6',
  folder: 'M3 6.5A1.5 1.5 0 014.5 5H9l2 2h8.5A1.5 1.5 0 0121 8.5v9a1.5 1.5 0 01-1.5 1.5h-15A1.5 1.5 0 013 17.5z',
  eye: 'M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12zM12 9a3 3 0 100 6 3 3 0 000-6z',
  'eye-off': 'M3 3l18 18M10.6 5.1A10 10 0 0112 5c6.5 0 10 7 10 7a17 17 0 01-3.2 4.2M6.6 6.6C3.7 8.4 2 12 2 12s3.5 7 10 7a9.7 9.7 0 005.4-1.6M9.9 9.9a3 3 0 004.2 4.2',
  copy: 'M9 9h11v11H9zM15 9V4H4v11h5',
  'expand-all': 'M8 9l4-4 4 4M8 15l4 4 4-4',
  'collapse-all': 'M8 5l4 4 4-4M8 19l4-4 4 4',
  chevron: 'M8 10l4 4 4-4',
  sun: 'M12 8a4 4 0 100 8 4 4 0 000-8zM12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5L19 19M5 19l1.5-1.5M17.5 6.5L19 5',
  moon: 'M20 14.5A8 8 0 019.5 4a8 8 0 1010.5 10.5z',
  download: 'M12 4v11M7 10l5 5 5-5M4 20h16',
  scale: 'M4 8h16M4 16h16M8 4v8M16 12v8',
  upgrade: 'M12 20V8M7 13l5-5 5 5M5 4h14',
  patch: 'M8 3h8l4 4v14H4V3zM9 13l2 2 4-4',
  trash: 'M4 7h16M9 7V4h6v3M6 7l1 14h10l1-14',
  plus: 'M12 5v14M5 12h14',
  dots: 'M5 12h.01M12 12h.01M19 12h.01',
  apps: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM16.5 13v7M13 16.5h7',
  modules: 'M8 7l-5 5 5 5M16 7l5 5-5 5M14 4l-4 16',
  values: 'M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1M15 4v4M9 10v4M17 16v4',
  integrations: 'M9 3v5M15 3v5M6 8h12v3a6 6 0 01-12 0zM12 17v4',
  terraform: 'M4 7l8-4 8 4-8 4zM4 12l8 4 8-4M4 17l8 4 8-4',
  inventory: 'M4 4h5v5H4zM4 15h5v5H4zM12 6.5h8M12 17.5h8M6.5 9v6',
  playbooks: 'M5 4h11a3 3 0 013 3v13H8a3 3 0 01-3-3zM5 17a3 3 0 013-3h11M10 7.5l4 2.5-4 2.5z',
  alert: 'M12 4l9 16H3zM12 10v4M12 17h.01',
  check: 'M5 12l5 5 9-9',
  external: 'M14 4h6v6M20 4l-9 9M18 14v6H4V6h6',
  link: 'M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1M14 10a4 4 0 00-5.7 0l-3 3a4 4 0 005.7 5.7l1-1',
  kubernetes: 'M12 3l7.8 4.5v9L12 21l-7.8-4.5v-9zM12 7.5v9M8.1 9.75l7.8 4.5M15.9 9.75l-7.8 4.5',
  // A pulse: metrics targets (ADR-0217).
  metrics: 'M3 12h4l3-7 4 14 3-7h4',
  network: 'M9 3h6v5H9zM12 8v4M5 12h14M5 12v3M19 12v3M12 12v3M3 15h4v5H3zM10 15h4v5h-4zM17 15h4v5h-4z',
  vault: 'M4 5h16v14H4zM12 9a3 3 0 100 6 3 3 0 000-6zM12 9V7.5M12 16.5V15M9 12H7.5M16.5 12H15M7 19v2M17 19v2',
  untracked: 'M6 3v12M6 15a3 3 0 103 3M14.5 4.5l5 5M19.5 4.5l-5 5',
  vm: 'M4 4h16v11H4zM8 19h8M12 15v4M8 8h3v3H8z',
  netboot: 'M12 3v8M8 7l4 4 4-4M4 15h16v5H4zM7 17.5h.01M11 17.5h6',
  // A sheet with a disk on it: what a machine installs.
  bootprofile: 'M6 3h12v18H6zM12 8a3.5 3.5 0 100 7 3.5 3.5 0 000-7zM12 11.5h.01M9 18h6',
  // A cloud with a gear-like dot: what a VM from an image is configured with.
  cloudinit: 'M7 18a4 4 0 01-.6-7.95A5.5 5.5 0 0117 9.5a4.25 4.25 0 01.5 8.5zM12 11v4M10 13h4',
  // A database with an arrow down: backups (ADR-0053).
  backup: 'M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3M20 6v5M4 12c0 1.7 3.6 3 8 3M18 14v7M15 18l3 3 3-3',
  terminal: 'M4 5h16v14H4zM7.5 9.5l3 2.5-3 2.5M12.5 15h4',
  keyboard: 'M3 6h18v12H3zM6.5 9.5h.01M10 9.5h.01M13.5 9.5h.01M17 9.5h.01M6.5 12.5h.01M17 12.5h.01M8 15.5h8',
  ssh: 'M4 5h16v14H4zM7 9l3 3-3 3M13 15h4M15 8v3',
  close: 'M6 6l12 12M18 6L6 18',
  pencil: 'M4 20h4L19 9l-4-4L4 16v4M13.5 6.5l4 4',
  'bell-off': 'M3 3l18 18M8.7 3.9A6 6 0 0118 8c0 3.1.6 5.3 1.3 6.8M17 17H3s3-2 3-9c0-.6.1-1.2.3-1.8M13.7 21a2 2 0 01-3.4 0',
  // The column of the menu and of the hosts, folded or not.
  sidebar: 'M4 5h16v14H4zM9 5v14',
  'rail-expand': 'M6 6l6 6-6 6M13 6l6 6-6 6',
  'rail-collapse': 'M18 6l-6 6 6 6M11 6l-6 6 6 6',
  search: 'M11 4a7 7 0 100 14 7 7 0 000-14zM20 20l-4-4',
  'split-right': 'M4 5h16v14H4zM12 5v14',
  'split-down': 'M4 5h16v14H4zM4 12h16',
  'move-out': 'M14 4h6v6M20 4l-8 8M18 14v6H4V6h6',
  broadcast: 'M12 12m-2 0a2 2 0 104 0 2 2 0 10-4 0M8 8a5.5 5.5 0 000 8M16 8a5.5 5.5 0 010 8M5 5a10 10 0 000 14M19 5a10 10 0 010 14',
  maximize: 'M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5',
  minimize: 'M9 4v5H4M15 4v5h5M9 20v-5H4M15 20v-5h5',
  zoom: 'M3 4h18v16H3zM7 10V8h2M15 8h2v2M17 14v2h-2M9 16H7v-2',
  previews: 'M3 4h18v16H3zM15 4v16M15 10h6M15 15h6',
  // Drawn for vpngw: the mesh map, a mesh node, the firewall.
  map: 'M3 6l6-2 6 2 6-2v14l-6 2-6-2-6 2zM9 4v14M15 6v14',
  node: 'M12 9a3 3 0 100 6 3 3 0 000-6zM12 3v6M12 15v6M4.5 7.5l5 3M14.5 13.5l5 3M4.5 16.5l5-3M14.5 10.5l5-3',
  refresh: 'M20 11a8 8 0 10-2.3 5.7M20 4v7h-7',
  filter: 'M4 5h16l-6 7.5V19l-4 2v-8.5z',
  firewall: 'M3 5h18v14H3zM3 9.7h18M3 14.3h18M9 5v4.7M15 5v4.7M6 9.7v4.6M12 9.7v4.6M18 9.7v4.6M9 14.3V19M15 14.3V19',
}
</script>

<template>
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" class="h-5 w-5 shrink-0" aria-hidden="true">
    <path :d="paths[name] ?? ''" />
  </svg>
</template>
