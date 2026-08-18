<script lang="ts">
  import { VpnHubClient } from '$lib/api/client';
  import type { AuthChallenge } from '$lib/api/types';
  import { fieldLabel, formatCountdown, isBrowserSignIn, isSecretField } from '$lib/vpnTypes';

  let {
    challenge,
    client,
    onclose
  }: {
    challenge: AuthChallenge;
    client: VpnHubClient;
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
      await client.submitAuth(challenge.client, challenge.id, { ...answers });
      clear();
      onclose(false);
    } catch (reason) {
      error = reason instanceof Error ? reason.message : 'The sign-in was not accepted.';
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
      error =
        reason instanceof Error
          ? reason.message
          : 'Could not cancel this sign-in. Stop the connection from its card.';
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
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="auth-title">
    <header>
      <div>
        <p class="eyebrow">{challenge.client}</p>
        <h2 id="auth-title">Sign in to continue</h2>
      </div>
      <!-- A closed credential dialog must not leave its container waiting forever.
           The explicit button and this window control perform the same cancellation. -->
      <button class="close" aria-label="Cancel sign-in and close" disabled={submitting} onclick={cancel}>×</button>
    </header>

    <section>
      <p class="prompt">{challenge.prompt || 'The gateway is asking you to sign in.'}</p>

      {#if lapsed}
        <!-- Said out loud rather than letting the window vanish: a completed sign-in
             and an expired one looked identical from here. -->
        <p class="error" role="alert">
          The sign-in time limit expired. Start the connection again to sign in.
        </p>
      {:else if browserSignIn}
        <div class="sso">
          <p>
            This sign-in happens in your own browser. Open the link, complete it, and the
            connection continues on its own. Closing this window cancels the attempt;
            leave it open while the browser sign-in is pending.
          </p>
          {#if challenge.sign_in_url}
            <!-- Opened only by an explicit operator action: the web interface never
                 opens a browser on its own. -->
            {#if opened}
              <p class="waiting" aria-live="polite">
                <span class="spinner" aria-hidden="true"></span>
                Waiting for the gateway to confirm…
              </p>
              <!-- Kept available: a browser window closed too early, or a sign-in
                   that was abandoned halfway, needs the page again. -->
              <a
                class="button secondary"
                href={challenge.sign_in_url}
                target="_blank"
                rel="noreferrer noopener"
              >Open the sign-in page again</a>
            {:else}
              <a
                class="button"
                href={challenge.sign_in_url}
                target="_blank"
                rel="noreferrer noopener"
                onclick={() => (opened = true)}
              >Open the sign-in page</a>
            {/if}
          {:else}
            <p class="error">This connection has no sign-in address configured.</p>
          {/if}
          {#if challenge.callback_port}
            <small>
              Your browser is redirected back to 127.0.0.1:{challenge.callback_port}, which the
              gateway chose. Only one browser sign-in runs at a time.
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
          <small>
            This is sent to the connection once and is not stored. A rejected sign-in is not
            retried automatically.
          </small>
        </form>
      {/if}

      {#if error}<p class="error" role="alert">{error}</p>{/if}
    </section>

    <footer>
      {#if !lapsed}
        <span class="countdown" aria-live="off">Expires in {formatCountdown(remaining)}</span>
        <button class="button secondary" disabled={submitting} onclick={cancel}>Cancel sign-in</button>
      {/if}
      {#if lapsed}
        <button class="button" onclick={dismiss}>Close</button>
      {:else if !browserSignIn}
        <button class="button" disabled={!complete || submitting} onclick={submit}>Sign in</button>
      {/if}
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 40; display: grid; place-items: center; padding: 1rem; background: rgba(2, 7, 12, 0.94); }
  .dialog { width: min(30rem, 100%); border: 1px solid var(--line-strong); background: var(--panel); box-shadow: 0 1.5rem 6rem rgba(0, 0, 0, 0.55); }
  header, footer { padding: 1.1rem 1.35rem; }
  header { display: flex; align-items: flex-start; justify-content: space-between; gap: 0.9rem; border-bottom: 1px solid var(--line); }
  .close { padding: 0 0.35rem; border: 0; background: none; color: var(--muted); font-size: 1.35rem; line-height: 1; cursor: pointer; }
  .close:hover:not(:disabled) { color: var(--text); }
  .close:disabled { cursor: default; opacity: 0.5; }
  footer { display: flex; align-items: center; justify-content: flex-end; gap: 0.6rem; border-top: 1px solid var(--line); }
  .countdown { margin-right: auto; color: var(--muted); font-size: 0.7rem; font-variant-numeric: tabular-nums; }
  h2 { margin: 0.15rem 0 0; font-size: 1.05rem; }
  section { display: grid; gap: 1rem; padding: 1.4rem 1.35rem; }
  .prompt { margin: 0; font-size: 0.85rem; }
  .sso { display: grid; gap: 0.7rem; }
  .sso p { margin: 0; color: var(--muted); font-size: 0.76rem; line-height: 1.5; }
  .sso a.button { justify-self: start; text-decoration: none; }
  .waiting { display: flex; align-items: center; gap: 0.5rem; color: var(--mint) !important; }
  .spinner { width: 0.8rem; height: 0.8rem; border: 2px solid rgba(73, 229, 180, 0.25); border-top-color: var(--mint); border-radius: 50%; animation: spin 0.8s linear infinite; }
  @keyframes spin { to { transform: rotate(360deg); } }
  @media (prefers-reduced-motion: reduce) { .spinner { animation-duration: 2.4s; } }
  form { display: grid; gap: 0.8rem; }
  label { display: grid; gap: 0.4rem; color: var(--muted); font-size: 0.74rem; font-weight: 750; }
  small { color: #60727e; font-size: 0.7rem; font-weight: 400; line-height: 1.45; }
  .error { margin: 0; color: var(--coral); font-size: 0.76rem; }
</style>
