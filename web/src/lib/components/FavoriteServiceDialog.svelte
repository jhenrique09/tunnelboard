<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later
  import { X } from '@lucide/svelte';
  import type { FavoriteService, FavoriteServiceInput } from '$lib/api/types';
  import { t } from '$lib/i18n';

  let { service = null, busy = false, onclose, onsave }: {
    service?: FavoriteService | null;
    busy?: boolean;
    onclose: () => void;
    onsave: (value: FavoriteServiceInput) => void;
  } = $props();

  let name = $state('');
  let protocol = $state<FavoriteServiceInput['protocol']>('https');
  let host = $state('');
  let port = $state(443);
  let path = $state('/');
  let action = $state<FavoriteServiceInput['action']>('open');
  let recurring = $state(false);
  let interval = $state<60 | 300 | 900 | 1800>(300);
  let routingPending = $state(false);
  $effect(() => {
    name = service?.name ?? '';
    protocol = service?.protocol ?? 'https';
    host = service?.host ?? '';
    port = service?.port ?? 443;
    path = service?.path ?? '/';
    action = service?.action ?? 'open';
    recurring = service?.probe_interval_seconds !== null && service?.probe_interval_seconds !== undefined;
    interval = service?.probe_interval_seconds ?? 300;
    routingPending = service?.routing_pending ?? false;
  });

  function changeProtocol(next: FavoriteServiceInput['protocol']) {
    protocol = next;
    if (next === 'http') port = 80;
    if (next === 'https') port = 443;
    if (next === 'ssh') port = 22;
    if (next === 'tcp') port = 1;
    if (next === 'ssh' || next === 'tcp') {
      action = 'copy';
      path = '';
    }
  }

  function submit(event: SubmitEvent) {
    event.preventDefault();
    onsave({
      name: name.trim(), protocol, host: host.trim(), port,
      path: protocol === 'http' || protocol === 'https' ? path.trim() || '/' : null,
      action, probe_interval_seconds: recurring ? interval : null,
      routing_pending: routingPending
    });
  }
</script>

<div class="backdrop" role="presentation">
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="service-dialog-title" tabindex="-1">
  <form onsubmit={submit}>
    <header><div><p>{t('services_eyebrow')}</p><h2 id="service-dialog-title">{service ? t('services_edit_title') : t('services_add_title')}</h2></div><button class="icon-button" type="button" aria-label={t('common_close')} onclick={onclose}><X size={17} /></button></header>
    <label>{t('services_name')}<input required maxlength="80" bind:value={name} disabled={busy} /></label>
    <div class="pair">
      <label>{t('services_protocol')}<select value={protocol} onchange={(event) => changeProtocol(event.currentTarget.value as FavoriteServiceInput['protocol'])} disabled={busy}><option value="https">HTTPS</option><option value="http">HTTP</option><option value="ssh">SSH</option><option value="tcp">TCP</option></select></label>
      <label>{t('services_port')}<input required type="number" min="1" max="65535" bind:value={port} disabled={busy} /></label>
    </div>
    <label>{t('services_host')}<input required maxlength="253" autocomplete="off" bind:value={host} disabled={busy} /></label>
    {#if protocol === 'http' || protocol === 'https'}
      <label>{t('services_path')}<input maxlength="2048" bind:value={path} disabled={busy} /></label>
      <label>{t('services_action')}<select bind:value={action} disabled={busy}><option value="open">{t('services_open')}</option><option value="copy">{t('services_copy')}</option></select></label>
    {/if}
    <label class="check"><input type="checkbox" bind:checked={routingPending} disabled={busy} /> <span>{t('services_route_later')}</span></label>
    <label class="check"><input type="checkbox" bind:checked={recurring} disabled={busy} /> <span>{t('services_recurring')}</span></label>
    {#if recurring}<label>{t('services_frequency')}<select bind:value={interval} disabled={busy}><option value={60}>{t('services_every_minute')}</option><option value={300}>{t('services_every_five_minutes')}</option><option value={900}>{t('services_every_fifteen_minutes')}</option><option value={1800}>{t('services_every_thirty_minutes')}</option></select></label>{/if}
    <footer><button type="button" disabled={busy} onclick={onclose}>{t('common_cancel')}</button><button class="primary" type="submit" disabled={busy}>{t('common_save_settings')}</button></footer>
  </form>
  </div>
</div>

<style>
  .backdrop { position: fixed; z-index: 80; inset: 0; display: grid; place-items: center; padding: 1rem; background: rgb(0 0 0 / .58); }
  .dialog { width: min(31rem, 100%); max-height: calc(100vh - 2rem); overflow: auto; padding: 1.35rem; border: 1px solid var(--line); border-radius: .9rem; background: var(--card); box-shadow: 0 1.5rem 5rem rgb(0 0 0 / .45); }
  header, footer, .pair { display: flex; gap: .8rem; }
  header { align-items: start; justify-content: space-between; margin-bottom: 1rem; }
  header p { margin: 0 0 .25rem; color: var(--acc); font-size: .72rem; text-transform: uppercase; }
  h2 { font-size: 1.15rem; }
  label { display: grid; gap: .35rem; margin-top: .8rem; color: var(--ink2); font-size: .8rem; }
  input, select { width: 100%; min-height: 2.35rem; padding: .45rem .6rem; border: 1px solid var(--line); border-radius: .45rem; color: var(--ink); background: var(--surface); }
  .pair > label { flex: 1; }
  .check { display: flex; grid-template-columns: auto 1fr; align-items: center; }
  .check input { width: auto; min-height: auto; }
  footer { justify-content: flex-end; margin-top: 1.3rem; }
  footer button { padding: .55rem .85rem; }
  @media (max-width: 520px) { .pair { flex-direction: column; gap: 0; } }
</style>
