<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later
  import { X } from '@lucide/svelte';
  import type { FavoriteService, FavoriteServiceInput } from '#lib/api/types.ts';
  import { t } from '#lib/i18n.ts';
  import { dialogEscape, dialogFocus } from '#lib/dialogFocus.ts';

  let { service = null, busy: externalBusy = false, onclose, onsave, onsaved }: {
    service?: FavoriteService | null;
    busy?: boolean;
    onclose: () => void;
    /** Resolves to a failure message, or null once the service is saved. */
    onsave: (value: FavoriteServiceInput) => Promise<string | null>;
    onsaved: () => void;
  } = $props();

  let saving = $state(false);
  let failure = $state('');
  const busy = $derived(externalBusy || saving);

  let name = $state('');
  let protocol = $state<FavoriteServiceInput['protocol']>('https');
  let host = $state('');
  let port = $state(443);
  let path = $state('/');
  let recurring = $state(false);
  let interval = $state<60 | 300 | 900 | 1800>(300);
  let routingPending = $state(false);
  $effect(() => {
    name = service?.name ?? '';
    protocol = service?.protocol ?? 'https';
    host = service?.host ?? '';
    port = service?.port ?? 443;
    path = service?.path ?? '/';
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
      path = '';
    }
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    saving = true;
    failure = '';
    const result = await onsave({
      name: name.trim(), protocol, host: host.trim(), port,
      path: protocol === 'http' || protocol === 'https' ? path.trim() || '/' : null,
      action: protocol === 'http' || protocol === 'https' ? 'open' : 'copy',
      probe_interval_seconds: recurring ? interval : null,
      routing_pending: routingPending
    }).finally(() => { saving = false; });
    // Close only once the save succeeded, so a rejected service keeps its input.
    if (result) failure = result;
    else onsaved();
  }
</script>

<div class="scrim" role="presentation">
  <div class="dialog" role="dialog" {@attach dialogFocus} {@attach dialogEscape(() => !busy && onclose())} aria-modal="true" aria-labelledby="service-dialog-title" tabindex="-1">
    <header><div><h2 id="service-dialog-title">{service ? t('services_edit_title') : t('services_add_title')}</h2><p>{t('services_dialog_description')}</p></div><button class="icon-button" type="button" aria-label={t('common_close')} disabled={busy} onclick={onclose}><X size={17} /></button></header>
    <form onsubmit={submit}>
      <div class="body">
        <label class="field">{t('services_name')}<input required maxlength="80" bind:value={name} disabled={busy} /></label>
        <div class="pair">
          <label class="field">{t('services_protocol')}<select value={protocol} onchange={(event) => changeProtocol(event.currentTarget.value as FavoriteServiceInput['protocol'])} disabled={busy}><option value="https">HTTPS</option><option value="http">HTTP</option><option value="ssh">SSH</option><option value="tcp">TCP</option></select></label>
          <label class="field">{t('services_port')}<input required type="number" min="1" max="65535" bind:value={port} disabled={busy} /></label>
        </div>
        <div class="pair address">
          <label class="field">{t('services_host')}<input required maxlength="253" autocomplete="off" bind:value={host} disabled={busy} /></label>
          {#if protocol === 'http' || protocol === 'https'}
            <label class="field">{t('services_path')}<input maxlength="2048" bind:value={path} disabled={busy} /></label>
          {/if}
        </div>
        <div class="choices">
          <label class="check"><input type="checkbox" bind:checked={routingPending} disabled={busy} /><span><strong>{t('services_route_later')}</strong><small>{t('services_route_later_help')}</small></span></label>
          <label class="check"><input type="checkbox" bind:checked={recurring} disabled={busy} /><span><strong>{t('services_recurring')}</strong><small>{t('services_recurring_help')}</small></span></label>
        </div>
        {#if recurring}<label class="field frequency">{t('services_frequency')}<select bind:value={interval} disabled={busy}><option value={60}>{t('services_every_minute')}</option><option value={300}>{t('services_every_five_minutes')}</option><option value={900}>{t('services_every_fifteen_minutes')}</option><option value={1800}>{t('services_every_thirty_minutes')}</option></select><small>{t('services_frequency_help')}</small></label>{/if}
        {#if failure}<p class="failure" role="alert">{failure}</p>{/if}
      </div>
      <footer><button class="button secondary" type="button" disabled={busy} onclick={onclose}>{t('common_cancel')}</button><button class="button" type="submit" disabled={busy}>{service ? t('services_save_changes') : t('services_add_action')}</button></footer>
    </form>
  </div>
</div>

<style>
  .scrim { position: fixed; z-index: 80; inset: 0; display: grid; place-items: center; }
  .dialog { width: min(36rem, 100%); max-height: calc(100vh - 2rem); overflow: hidden; }
  header, footer, .pair { display: flex; gap: .8rem; }
  header { align-items: flex-start; justify-content: space-between; }
  header p { margin: .35rem 0 0; color: var(--ink2); font-size: .82rem; line-height: 1.45; }
  .body { display: grid; max-height: calc(100vh - 13rem); gap: .75rem; overflow-y: auto; }
  .field { display: grid; gap: .4rem; color: var(--ink2); font-size: .8rem; }
  .pair > label { flex: 1; }
  .address > label:first-child { flex: 1.5; }
  .choices { display: grid; gap: .55rem; }
  .check { display: grid; grid-template-columns: auto minmax(0, 1fr); align-items: start; gap: .7rem; padding: .75rem .8rem; border: 1px solid var(--line); border-radius: 10px; background: var(--sunk); cursor: pointer; }
  .check input { width: 1rem; height: 1rem; min-height: 0; margin: .15rem 0 0; padding: 0; accent-color: var(--acc); }
  .check span { display: grid; gap: .2rem; }
  .check strong { color: var(--ink); font-size: .8rem; font-weight: 500; }
  .check small { color: var(--ink3); font-size: .74rem; line-height: 1.4; }
  .frequency { padding: .8rem; border: 1px solid var(--line); border-radius: 10px; background: var(--sunk); }
  .frequency select { background-color: var(--card); }
  .frequency small { line-height: 1.4; }
  footer { justify-content: flex-end; }
  .failure { margin: 0; color: var(--danger); font-size: .8rem; line-height: 1.45; }
  @media (max-width: 520px) { .pair { flex-direction: column; gap: .75rem; } }
</style>
