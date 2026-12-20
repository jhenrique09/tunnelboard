<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import {
    Circle,
    CircleCheck,
    CircleOff,
    CircleQuestionMark,
    CircleX,
    KeyRound,
    LoaderCircle,
    RefreshCw,
    ShieldAlert,
    TriangleAlert
  } from '@lucide/svelte';
  import type { StatusPresentation, StatusShape } from '#lib/statusPresentation.ts';

  // Decorative: the status label beside it names the state.
  let { presentation }: { presentation: StatusPresentation } = $props();

  const icons: Record<StatusShape, typeof Circle> = {
    circle: Circle,
    spinner: LoaderCircle,
    reconnect: RefreshCw,
    key: KeyRound,
    check: CircleCheck,
    triangle: TriangleAlert,
    cross: CircleX,
    shield: ShieldAlert,
    question: CircleQuestionMark,
    off: CircleOff
  };
  const Icon = $derived(icons[presentation.shape]);
</script>

<span
  class={['status-indicator', presentation.tone, { animated: presentation.animated }]}
  data-status={presentation.kind}
  aria-hidden="true"
><Icon size={15} strokeWidth={2.25} /></span>

<style>
  .status-indicator { display: inline-grid; width: 1rem; height: 1rem; flex: 0 0 auto; place-items: center; }
  .muted { color: var(--ink3); }
  .info { color: var(--acc); }
  .warning { color: var(--warn); }
  .success { color: var(--ok); }
  .danger { color: var(--danger); }
  .animated :global(svg) { animation: status-spin 1.4s linear infinite; }
  @keyframes status-spin { to { transform: rotate(360deg); } }
  @media (prefers-reduced-motion: reduce) { .animated :global(svg) { animation: none; } }
</style>
