<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { t, type MessageId } from '#lib/i18n.ts';

  const statusMessages: Record<string, MessageId> = {
    ready: 'status_ready', stopped: 'status_stopped', warning: 'status_warning',
    missing: 'status_missing', incompatible: 'status_incompatible',
    not_checked: 'status_not_checked', connected: 'status_connected',
    connecting: 'status_connecting', auth_required: 'status_auth_required',
    untrusted: 'status_untrusted', degraded: 'status_degraded', failed: 'status_failed',
    unknown: 'status_unknown', outdated: 'status_outdated', unsupported: 'status_incompatible'
  };

  let {
    status,
    label = statusMessages[status] ? t(statusMessages[status]) : status
  }: { status: string; label?: string } = $props();
</script>

<span class:positive={status === 'ready' || status === 'connected'} class:negative={status === 'missing' || status === 'incompatible' || status === 'failed' || status === 'unsupported' || status === 'untrusted'} class:warning={status === 'stopped' || status === 'warning' || status === 'degraded' || status === 'not_checked' || status === 'auth_required' || status === 'outdated'}>
  <i></i>{label}
</span>

<style>
  span {
    display: inline-flex;
    align-items: center;
    gap: 0.45rem;
    width: fit-content;
    color: var(--muted);
    font-size: 0.72rem;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
  }

  i {
    width: 0.48rem;
    height: 0.48rem;
    border-radius: 50%;
    background: currentColor;
    box-shadow: 0 0 0.6rem currentColor;
  }

  .positive { color: var(--ok); }
  .negative { color: var(--danger); }
  .warning { color: var(--warn); }
</style>
