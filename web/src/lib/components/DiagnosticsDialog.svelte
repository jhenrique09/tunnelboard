<script lang="ts">
  import { onMount } from 'svelte';
  import type { VpnHubClient } from '$lib/api/client';
  import type { DiagnosticResult, DiagnosticTool, VpnSummary } from '$lib/api/types';

  let { vpn, client, onclose }: { vpn: VpnSummary; client: VpnHubClient; onclose: () => void } = $props();

  let tool = $state<DiagnosticTool | 'shell'>('shell');
  let target = $state('');
  let showHeaders = $state(false);
  let running = $state(false);
  let result = $state<DiagnosticResult | null>(null);
  let error = $state('');
  let shellOutput = $state('');
  let shellCommand = $state('');
  let shellState = $state<'connecting' | 'open' | 'closed' | 'failed'>('connecting');
  let socket: WebSocket | null = null;

  function appendShell(value: string) {
    shellOutput = (shellOutput + value).slice(-128 * 1024);
  }

  async function connectShell() {
    try {
      const connection = await client.shellConnection(vpn.id);
      socket = new WebSocket(connection.url, connection.protocols);
      socket.onopen = () => {
        shellState = 'open';
        appendShell('Interactive /bin/sh session opened.\n');
      };
      socket.onmessage = (event) => appendShell(String(event.data));
      socket.onerror = () => {
        shellState = 'failed';
        appendShell('\nThe shell connection failed.\n');
      };
      socket.onclose = () => {
        if (shellState !== 'failed') shellState = 'closed';
      };
    } catch (reason) {
      shellState = 'failed';
      appendShell(reason instanceof Error ? reason.message : 'Could not open the container shell.');
    }
  }

  function sendShell() {
    if (!shellCommand.trim() || socket?.readyState !== WebSocket.OPEN) return;
    socket.send(`${shellCommand}\n`);
    shellCommand = '';
  }

  async function runDiagnostic() {
    if (tool === 'shell' || !target.trim()) return;
    running = true;
    result = null;
    error = '';
    try {
      result = await client.diagnostic(vpn.id, tool, target, showHeaders);
    } catch (reason) {
      error = reason instanceof Error ? reason.message : 'The diagnostic command failed.';
    } finally {
      running = false;
    }
  }

  function downloadResponse() {
    if (!result?.download_base64) return;
    const bytes = Uint8Array.from(atob(result.download_base64), (character) => character.charCodeAt(0));
    const blob = new Blob([bytes], { type: result.content_type ?? 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = result.download_name ?? 'response.bin';
    link.click();
    URL.revokeObjectURL(url);
  }

  function close() {
    socket?.close();
    onclose();
  }

  onMount(() => {
    void connectShell();
    return () => socket?.close();
  });
</script>

<svelte:window onkeydown={(event) => event.key === 'Escape' && close()} />

<div class="scrim" role="presentation" onclick={(event) => event.target === event.currentTarget && close()}>
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="diagnostics-title">
    <header>
      <div><p class="eyebrow">Running container</p><h2 id="diagnostics-title">{vpn.name} debug tools</h2></div>
      <button class="icon-button" aria-label="Close debug tools" onclick={close}>×</button>
    </header>

    <nav aria-label="Debug tool">
      {#each [['shell', 'Shell'], ['ping', 'Ping'], ['traceroute', 'Trace route'], ['curl', 'Curl']] as entry}
        <button class:active={tool === entry[0]} onclick={() => (tool = entry[0] as typeof tool)}>{entry[1]}</button>
      {/each}
    </nav>

    {#if tool === 'shell'}
      <section class="shell">
        <div class="terminal" aria-live="polite"><pre>{shellOutput || 'Opening container shell…'}</pre></div>
        <form onsubmit={(event) => { event.preventDefault(); sendShell(); }}>
          <span>$</span>
          <input aria-label="Shell command" bind:value={shellCommand} disabled={shellState !== 'open'} autocomplete="off" />
          <button class="button" disabled={shellState !== 'open' || !shellCommand.trim()}>Run</button>
        </form>
        <small>Session: {shellState}. Closing this dialog closes the attached shell.</small>
      </section>
    {:else}
      <section class="command">
        <label>
          <span>{tool === 'curl' ? 'HTTP or HTTPS URL' : 'Host or IP address'}</span>
          <input bind:value={target} placeholder={tool === 'curl' ? 'https://example.com/' : '10.0.0.1'} />
        </label>
        {#if tool === 'curl'}
          <label class="check"><input type="checkbox" bind:checked={showHeaders} /> Show received response headers</label>
        {/if}
        <button class="button" disabled={running || !target.trim()} onclick={runDiagnostic}>
          {running ? 'Running…' : `Run ${tool}`}
        </button>
      </section>

      <section class="result" aria-live="polite">
        {#if error}<p class="error" role="alert">{error}</p>{/if}
        {#if result}
          <div class="metadata">
            <span>Exit {result.exit_code}</span>
            {#if result.status_code !== null}<span>HTTP {result.status_code}</span>{/if}
            {#if result.content_type}<span>{result.content_type}</span>{/if}
            {#if result.body_bytes}<span>{result.body_bytes} bytes</span>{/if}
          </div>
          {#if result.output}<h3>Verbose output</h3><pre>{result.output}</pre>{/if}
          {#if result.body !== null}
            <h3>Response body{result.body_truncated ? ' · first 1000 characters' : ''}</h3>
            <pre>{result.body}</pre>
          {:else if result.download_base64}
            <div class="download">
              <p>The response is not text. Download it to inspect the original bytes.</p>
              <button class="button secondary" onclick={downloadResponse}>Download {result.download_name}</button>
            </div>
          {/if}
        {:else if !error}
          <p class="placeholder">Run a command to see its bounded output here.</p>
        {/if}
      </section>
    {/if}
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 48; display: grid; place-items: center; padding: 1rem; background: rgba(2, 7, 12, 0.9); backdrop-filter: blur(9px); }
  .dialog { display: grid; grid-template-rows: auto auto minmax(0, 1fr); width: min(72rem, 100%); height: min(48rem, calc(100vh - 2rem)); border: 1px solid var(--line-strong); background: var(--panel); box-shadow: 0 1.5rem 6rem rgba(0, 0, 0, 0.58); }
  header { display: flex; align-items: center; justify-content: space-between; padding: 1rem 1.2rem; border-bottom: 1px solid var(--line); }
  h2, h3 { margin: 0; } h2 { font-size: 1.15rem; } h3 { padding: 0.75rem 1rem 0.35rem; color: var(--muted); font-size: 0.68rem; text-transform: uppercase; }
  nav { display: flex; gap: 0.35rem; padding: 0.65rem 1rem; border-bottom: 1px solid var(--line); }
  nav button { padding: 0.4rem 0.65rem; border: 1px solid var(--line-strong); color: var(--muted); background: transparent; }
  nav button.active { border-color: var(--mint); color: var(--mint); background: rgba(73, 229, 180, 0.06); }
  .shell, .result { min-height: 0; overflow: auto; }
  .shell { display: grid; grid-template-rows: 1fr auto auto; }
  .terminal, .result pre { overflow: auto; background: #050a0f; }
  pre { margin: 0; padding: 1rem; color: #b8c8d1; font: 0.72rem/1.55 ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; white-space: pre-wrap; overflow-wrap: anywhere; }
  .shell form { display: grid; grid-template-columns: auto 1fr auto; align-items: center; gap: 0.6rem; padding: 0.7rem 1rem; border-top: 1px solid var(--line); }
  .shell small { padding: 0 1rem 0.7rem; color: var(--muted); }
  .command { display: flex; align-items: end; gap: 0.8rem; padding: 1rem; border-bottom: 1px solid var(--line); }
  .command label:not(.check) { flex: 1; } label span { display: block; margin-bottom: 0.35rem; color: var(--muted); font-size: 0.7rem; }
  input:not([type='checkbox']) { width: 100%; min-height: 2.35rem; border: 1px solid var(--line-strong); color: var(--text); background: #071019; padding: 0.45rem 0.6rem; }
  .check { display: flex; align-items: center; gap: 0.4rem; color: var(--muted); font-size: 0.7rem; }
  .metadata { display: flex; flex-wrap: wrap; gap: 0.5rem; padding: 0.75rem 1rem; border-bottom: 1px solid var(--line); }
  .metadata span { padding: 0.25rem 0.4rem; border: 1px solid var(--line-strong); color: var(--muted); font-size: 0.66rem; }
  .download, .placeholder, .error { margin: 0; padding: 1rem; } .download p, .placeholder { color: var(--muted); } .error { color: var(--coral); }
  @media (max-width: 640px) { .scrim { padding: 0; } .dialog { height: 100vh; } .command { align-items: stretch; flex-direction: column; } }
</style>
