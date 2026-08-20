<script lang="ts">
  import { VpnHubClient } from '$lib/api/client';
  import type { AuthChallenge } from '$lib/api/types';
  import { formatCountdown } from '$lib/vpnTypes';

  let {
    challenge,
    client,
    onclose
  }: {
    challenge: AuthChallenge;
    client: VpnHubClient;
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
      error =
        reason instanceof Error
          ? reason.message
          : 'Could not confirm the gateway certificate.';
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
      error =
        reason instanceof Error
          ? reason.message
          : 'Could not cancel this certificate confirmation.';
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
    role="alertdialog"
    aria-modal="true"
    aria-labelledby="gateway-certificate-title"
  >
    <header>
      <div>
        <p class="eyebrow">{challenge.client}</p>
        <h2 id="gateway-certificate-title">Confirm the new gateway certificate</h2>
      </div>
      <button
        class="close"
        aria-label="Cancel certificate confirmation and close"
        disabled={submitting}
        onclick={cancel}
      >×</button>
    </header>

    <section>
      <p>
        The gateway presented a certificate that differs from the one saved for this
        connection. Compare the SHA-256 fingerprint with a trusted source before continuing.
      </p>
      <code>{fingerprint}</code>

      {#if lapsed}
        <p class="error" role="alert">
          This confirmation expired. Start the connection again; browser sign-in will be
          required only because the original challenge is no longer active.
        </p>
      {:else}
        <label class="verification">
          <input type="checkbox" bind:checked={verified} disabled={submitting} />
          I recognize this gateway.
        </label>
        <small>
          The current SAML session remains paused for {formatCountdown(remaining)} while
          VPN Hub waits. Confirming saves this fingerprint only to this connection and
          continues the same authentication attempt.
        </small>
      {/if}

      {#if error}<p class="error" role="alert">{error}</p>{/if}
    </section>

    <footer>
      <button class="button secondary" disabled={submitting} onclick={cancel}>Cancel</button>
      <button
        class="button"
        disabled={submitting || lapsed || !verified || !digest}
        onclick={confirm}
      >{submitting ? 'Confirming…' : 'Trust certificate and continue'}</button>
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 62; display: grid; place-items: center; padding: 1rem; background: rgba(2, 7, 12, 0.94); backdrop-filter: blur(9px); }
  .dialog { width: min(38rem, 100%); border: 1px solid rgba(255, 183, 77, 0.45); background: var(--panel); box-shadow: 0 1.5rem 6rem rgba(0, 0, 0, 0.55); }
  header, footer { display: flex; align-items: center; justify-content: space-between; gap: 1rem; padding: 1.2rem 1.3rem; }
  header { border-bottom: 1px solid var(--line); }
  footer { justify-content: flex-end; border-top: 1px solid var(--line); }
  section { display: grid; gap: 1rem; padding: 1.3rem; }
  h2, section p { margin: 0; }
  h2 { margin-top: 0.15rem; font-size: 1.1rem; }
  section > p { color: var(--muted); font-size: 0.78rem; line-height: 1.6; }
  code { padding: 0.85rem; overflow-wrap: anywhere; border: 1px solid var(--line); color: var(--amber); background: rgba(255, 183, 77, 0.06); font-size: 0.75rem; line-height: 1.55; }
  .verification { display: grid; grid-template-columns: auto 1fr; align-items: start; gap: 0.55rem; color: var(--text); font-size: 0.78rem; font-weight: 700; }
  .verification input { margin-top: 0.1rem; }
  small { color: #60727e; font-size: 0.7rem; line-height: 1.5; }
  .error { color: var(--coral); }
  .close { padding: 0 0.35rem; border: 0; color: var(--muted); background: none; font-size: 1.35rem; cursor: pointer; }
</style>
