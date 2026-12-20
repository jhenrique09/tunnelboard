<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { X } from '@lucide/svelte';
  import { TunnelBoardClient } from '#lib/api/client.ts';
  import type { AuthChallenge } from '#lib/api/types.ts';
  import { formatCountdown } from '#lib/vpnTypes.ts';
  import { t } from '#lib/i18n.ts';
  import { userFacingError } from '#lib/userError.ts';
  import { dialogFocus } from '#lib/dialogFocus.ts';

  let {
    challenge,
    client,
    onclose
  }: {
    challenge: AuthChallenge;
    client: TunnelBoardClient;
    onclose: (cancelled?: boolean) => void;
  } = $props();

  let verified = $state(false);
  let submitting = $state(false);
  let error = $state('');
  let ticks = $state(0);

  const digest = $derived(challenge.gateway_certificate_sha256 ?? '');
  const fingerprint = $derived(digest.match(/.{2}/g)?.join(':') ?? digest);
  const remaining = $derived(Math.max(0, challenge.expires_in - ticks));
  const lapsed = $derived(remaining <= 0);

  $effect(() => {
    challenge.expires_in;
    ticks = 0;
  });
  $effect(() => {
    const tick = setInterval(() => ticks++, 1000);
    return () => clearInterval(tick);
  });

  async function confirm() {
    if (!verified || !digest || lapsed || submitting) return;
    submitting = true;
    error = '';
    try {
      await client.confirmGatewayCertificate(challenge.client, challenge.id, digest);
      onclose(false);
    } catch (reason) {
      error = userFacingError(reason, t('certificate_confirm_failed'));
    } finally {
      submitting = false;
    }
  }

  async function cancel() {
    if (submitting) return;
    submitting = true;
    error = '';
    try {
      await client.cancelAuth(challenge.client, challenge.id);
      onclose(true);
    } catch (reason) {
      error = userFacingError(reason, t('certificate_cancel_failed'));
    } finally {
      submitting = false;
    }
  }
</script>

<svelte:window
  onkeydown={(event) => {
    if (event.key === 'Escape' && !submitting) void cancel();
  }}
/>

<div class="scrim" role="presentation">
  <div
    class="dialog"
    role="alertdialog" {@attach dialogFocus}
    aria-modal="true"
    aria-labelledby="gateway-certificate-title"
  >
    <header>
      <div>
        <p class="eyebrow">{challenge.client}</p>
        <h2 id="gateway-certificate-title">{t('certificate_title')}</h2>
      </div>
      <button
      class="icon-button"
        aria-label={t('certificate_close')}
        disabled={submitting}
        onclick={cancel}
      ><X size={16} /></button>
    </header>

    <section>
      <p>{t('certificate_description')}</p>
      <code>{fingerprint}</code>

      {#if lapsed}
        <p class="error" role="alert">{t('certificate_expired')}</p>
      {:else}
        <label class="verification">
          <input type="checkbox" bind:checked={verified} disabled={submitting} />
          {t('certificate_recognize')}
        </label>
        <small>{t('certificate_time_remaining', { time: formatCountdown(remaining) })}</small>
      {/if}

      {#if error}<p class="error" role="alert">{error}</p>{/if}
    </section>

    <footer>
      <button class="button secondary" disabled={submitting} onclick={cancel}>{t('common_cancel')}</button>
      <button
        class="button"
        disabled={submitting || lapsed || !verified || !digest}
        onclick={confirm}
      >{submitting ? t('certificate_confirming') : t('certificate_trust')}</button>
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 62; display: grid; place-items: center; }
  .dialog { width: min(38rem, 100%); }
  header, footer { display: flex; align-items: center; justify-content: space-between; gap: 1rem; }
  footer { justify-content: flex-end; }
  section { display: grid; gap: 1rem; padding: 1.25rem 1.75rem 1.5rem; }
  h2, section p { margin: 0; }
  section > p { color: var(--ink2); font-size: 0.84rem; line-height: 1.55; }
  code { padding: 1rem; overflow-wrap: anywhere; border-radius: 10px; color: var(--warn); background: var(--sunk); font-size: 0.78rem; line-height: 1.55; }
  .verification { display: grid; grid-template-columns: 1rem minmax(0, 1fr); align-items: center; width: 100%; gap: 0.55rem; color: var(--ink); font-size: 0.81rem; font-weight: 400; line-height: 1.3; }
  .verification input { width: 1rem; height: 1rem; min-height: 1rem; margin: 0; padding: 0; }
  small { color: var(--ink3); font-size: 0.76rem; line-height: 1.5; }
  .error { color: var(--danger); }
</style>
