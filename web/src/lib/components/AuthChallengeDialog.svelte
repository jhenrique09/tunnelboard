<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { X } from '@lucide/svelte';
  import { TunnelBoardClient } from '#lib/api/client.ts';
  import type { AuthChallenge } from '#lib/api/types.ts';
  import { userFacingError } from '#lib/userError.ts';
  import {
    authPrompt,
    canRememberSignIn,
    fieldLabel,
    formatCountdown,
    isBrowserSignIn,
    isSecretField
  } from '#lib/vpnTypes.ts';
  import { t } from '#lib/i18n.ts';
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

  // Answers live in this component and nowhere else. They are sent once and
  // cleared; nothing is kept for a retry, because a rejected sign-in must not be
  // retried automatically.
  let answers = $state<Record<string, string>>({});
  let submitting = $state(false);
  let error = $state('');
  let opened = $state(false);

  const browserSignIn = $derived(isBrowserSignIn(challenge.method));
  // Offered only for a username and password: a one-time code or a passphrase is
  // single use by definition. On by default, because an operator whose stored item
  // had vanished retyped the password on every reconnect, never finding the separate
  // settings action that repairs it. The host keeps it only once the connection it
  // opens is established, so a mistyped or expired password is never stored.
  let remember = $state(true);
  const rememberable = $derived(canRememberSignIn(challenge));

  // The driver reports how long its request still has, recomputed on every poll. This
  // counts the seconds since that report so the window moves between polls, and the
  // count resets whenever a fresh report arrives. At zero the request is gone: the
  // link would be refused, so it is withdrawn rather than left there to be clicked.
  let ticks = $state(0);
  $effect(() => {
    challenge.expires_in;
    ticks = 0;
  });
  $effect(() => {
    const tick = setInterval(() => ticks++, 1000);
    return () => clearInterval(tick);
  });
  const remaining = $derived(Math.max(0, challenge.expires_in - ticks));
  const lapsed = $derived(remaining <= 0);
  // Every field answered, and there is at least one to answer. A challenge with no
  // fields is completed in the browser; submitting an empty answer set is not a
  // sign-in, and the connection rejects it as a malformed request.
  const complete = $derived(
    challenge.fields.length > 0 &&
      challenge.fields.every((name) => (answers[name] ?? '').length > 0)
  );

  function clear() {
    for (const name of Object.keys(answers)) answers[name] = '';
    answers = {};
  }

  function dismiss() {
    clear();
    onclose(false);
  }

  async function submit(event: Event) {
    event.preventDefault();
    if (!complete || submitting) return;
    submitting = true;
    error = '';
    try {
      const keep = rememberable && remember;
      await client.submitAuth(challenge.client, challenge.id, { ...answers }, keep);
      clear();
      onclose(false);
    } catch (reason) {
      error = userFacingError(reason, t('sign_in_not_accepted'));
      clear();
    } finally {
      submitting = false;
    }
  }

  async function cancel() {
    submitting = true;
    error = '';
    try {
      await client.cancelAuth(challenge.client, challenge.id);
      clear();
      onclose(true);
    } catch (reason) {
      error = userFacingError(
        reason,
        t('sign_in_cancel_failed')
      );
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
  <div class="dialog" role="dialog" {@attach dialogFocus} aria-modal="true" aria-labelledby="auth-title">
    <header>
      <div>
        <p class="eyebrow">{challenge.client}</p>
        <h2 id="auth-title">{t('sign_in_title')}</h2>
      </div>
      <!-- A closed credential dialog must not leave its container waiting forever.
           The explicit button and this window control perform the same cancellation. -->
      <button class="icon-button" aria-label={t('sign_in_close')} disabled={submitting} onclick={cancel}><X size={16} /></button>
    </header>

    <section>
      <p class="prompt">{authPrompt(challenge)}</p>

      {#if lapsed}
        <!-- Said out loud rather than letting the window vanish: a completed sign-in
             and an expired one looked identical from here. -->
        <p class="error" role="alert">
          {t('sign_in_expired')}
        </p>
      {:else if browserSignIn}
        <div class="sso">
          <p>{t('sign_in_browser_description')}</p>
          {#if challenge.sign_in_url}
            <!-- Opened only by an explicit operator action: the web interface never
                 opens a browser on its own. -->
            {#if opened}
              <p class="waiting" aria-live="polite">
                <span class="spinner" aria-hidden="true"></span>
                {t('sign_in_waiting_gateway')}
              </p>
              <!-- Kept available: a browser window closed too early, or a sign-in
                   that was abandoned halfway, needs the page again. -->
              <a
                class="button secondary"
                href={challenge.sign_in_url}
                target="_blank"
                rel="noreferrer noopener"
              >{t('sign_in_open_again')}</a>
            {:else}
              <a
                class="button"
                href={challenge.sign_in_url}
                target="_blank"
                rel="noreferrer noopener"
                onclick={() => (opened = true)}
              >{t('sign_in_open')}</a>
            {/if}
          {:else}
            <p class="error">{t('sign_in_address_missing')}</p>
          {/if}
          {#if challenge.callback_port}
            <small>
              {t('sign_in_callback', { port: challenge.callback_port })}
            </small>
          {/if}
        </div>
      {:else}
        <form onsubmit={submit}>
          {#each challenge.fields as name (name)}
            <label>
              {fieldLabel(name)}
              <input
                type={isSecretField(name) ? 'password' : 'text'}
                autocomplete={isSecretField(name) ? 'current-password' : 'username'}
                bind:value={answers[name]}
                disabled={submitting}
              />
            </label>
          {/each}
          {#if rememberable}
            <label class="remember">
              <input type="checkbox" bind:checked={remember} disabled={submitting} />
              <span>{t('sign_in_remember')}</span>
            </label>
          {/if}
          <small>
            {remember && rememberable ? t('sign_in_remember_help') : t('sign_in_not_stored')}
          </small>
        </form>
      {/if}

      {#if error}<p class="error" role="alert">{error}</p>{/if}
    </section>

    <footer>
      {#if !lapsed}
        <span class="countdown" aria-live="off">{t('sign_in_expires', { time: formatCountdown(remaining) })}</span>
        <button class="button secondary" disabled={submitting} onclick={cancel}>{t('sign_in_cancel')}</button>
      {/if}
      {#if lapsed}
        <button class="button" onclick={dismiss}>{t('common_close')}</button>
      {:else if !browserSignIn}
        <button class="button" disabled={!complete || submitting} onclick={submit}>{t('sign_in_action')}</button>
      {/if}
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 40; display: grid; place-items: center; }
  .dialog { width: min(37.5rem, 100%); overflow: hidden; }
  header { display: flex; align-items: flex-start; justify-content: space-between; gap: 1rem; }
  footer { display: flex; align-items: center; justify-content: flex-end; gap: 0.625rem; }
  .countdown { margin-right: auto; color: var(--ink3); font-size: 0.76rem; font-variant-numeric: tabular-nums; }
  section { display: grid; gap: 1rem; padding: 0.25rem 1.75rem 1.5rem; }
  .prompt { margin: 0; color: var(--ink2); font-size: 0.875rem; line-height: 1.5; }
  .sso { display: grid; gap: 0.75rem; padding: 1rem; border-radius: 10px; background: var(--sunk); }
  .sso p { margin: 0; color: var(--ink2); font-size: 0.82rem; line-height: 1.5; }
  .sso a.button { justify-self: start; text-decoration: none; }
  .waiting { display: flex; align-items: center; gap: 0.5rem; color: var(--ok) !important; }
  .spinner { width: 0.8rem; height: 0.8rem; border: 2px solid var(--line2); border-top-color: var(--acc); border-radius: 50%; animation: spin 0.8s linear infinite; }
  @keyframes spin { to { transform: rotate(360deg); } }
  @media (prefers-reduced-motion: reduce) { .spinner { animation-duration: 2.4s; } }
  form { display: grid; gap: 0.8rem; }
  label { display: grid; gap: 0.4rem; }
  label.remember { display: flex; align-items: center; justify-content: flex-start; gap: 0.55rem; color: var(--ink2); font-size: 0.82rem; cursor: pointer; }
  small { color: var(--ink3); font-size: 0.76rem; font-weight: 400; line-height: 1.45; }
  .error { margin: 0; color: var(--danger); font-size: 0.8rem; }
</style>
