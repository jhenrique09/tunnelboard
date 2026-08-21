<script lang="ts">
  import { onMount } from 'svelte';
  import { Terminal } from '@xterm/xterm';
  import { FitAddon } from '@xterm/addon-fit';
  import { X } from '@lucide/svelte';
  import '@xterm/xterm/css/xterm.css';
  import type { TunnelBoardClient } from '$lib/api/client';
  import type { ShellConnection } from '$lib/api/shellTransport';
  import type { DiagnosticResult, DiagnosticTool, VpnSummary } from '$lib/api/types';
  import { userFacingError } from '$lib/userError';
  import { formatNumber, t, type MessageId } from '$lib/i18n';

  let { vpn, client, open, onclose }: {
    vpn: VpnSummary;
    client: TunnelBoardClient;
    open: boolean;
    onclose: () => void;
  } = $props();

  let tool = $state<DiagnosticTool | 'shell'>('shell');
  let target = $state('');
  let running = $state(false);
  let result = $state<DiagnosticResult | null>(null);
  let error = $state('');
  let shellState = $state<'connecting' | 'open' | 'closed' | 'failed'>('connecting');
  let shell: ShellConnection | null = null;
  let shellConnectionPending = false;
  let terminalElement: HTMLDivElement;
  let terminal: Terminal | null = null;
  let fitAddon: FitAddon | null = null;
  let resizeObserver: ResizeObserver | null = null;
  const toolLabels: Record<DiagnosticTool | 'shell', MessageId> = {
    shell: 'diagnostics_shell', ping: 'diagnostics_ping',
    traceroute: 'diagnostics_traceroute', curl: 'diagnostics_curl'
  };

  function writeTerminal(value: string | Uint8Array) {
    terminal?.write(value);
  }

  function handleTerminalKey(event: KeyboardEvent): boolean {
    if (
      event.type === 'keydown' &&
      event.ctrlKey &&
      !event.altKey &&
      !event.metaKey &&
      !event.shiftKey &&
      event.key.toLowerCase() === 'c'
    ) {
      shell?.write(Uint8Array.of(3));
      return false;
    }
    return true;
  }

  function sendTerminalSize() {
    if (!shell || !terminal) return;
    shell.resize(terminal.rows, terminal.cols);
  }

  async function connectShell() {
    if (
      shellConnectionPending || shell
    ) return;
    shellConnectionPending = true;
    shellState = 'connecting';
    try {
      const nextShell = await client.openShell(vpn.id);
      shell = nextShell;
      nextShell.onData(writeTerminal);
      nextShell.onClose(() => {
        if (shell !== nextShell) return;
        shell = null;
        if (shellState !== 'failed') shellState = 'closed';
      });
      shellState = 'open';
      sendTerminalSize();
      terminal?.focus();
    } catch (reason) {
      shellState = 'failed';
      writeTerminal(userFacingError(reason, t('diagnostics_shell_failed')));
    } finally {
      shellConnectionPending = false;
    }
  }

  function selectTool(next: DiagnosticTool | 'shell') {
    tool = next;
    result = null;
    error = '';
    if (next === 'shell') {
      requestAnimationFrame(() => {
        fitAddon?.fit();
        terminal?.focus();
      });
    }
  }

  async function runDiagnostic() {
    if (tool === 'shell' || !target.trim()) return;
    running = true;
    result = null;
    error = '';
    try {
      result = await client.diagnostic(vpn.id, tool, target);
    } catch (reason) {
      error = userFacingError(reason, t('diagnostics_command_failed'));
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
    onclose();
  }

  $effect(() => {
    if (!open) return;
    requestAnimationFrame(() => {
      fitAddon?.fit();
      terminal?.focus();
      if (terminal && !shell) {
        void connectShell();
      }
    });
  });

  onMount(() => {
    terminal = new Terminal({
      cursorBlink: true,
      cursorStyle: 'block',
      cursorInactiveStyle: 'block',
      fontFamily: '"JetBrains Mono", "Cascadia Mono", SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace',
      fontSize: 14,
      lineHeight: 1.15,
      scrollback: 5000,
      theme: {
        background: '#050a0f',
        foreground: '#c7d4dc',
        cursor: '#49e5b4',
        selectionBackground: '#315b67'
      }
    });
    fitAddon = new FitAddon();
    terminal.loadAddon(fitAddon);
    terminal.open(terminalElement);
    terminal.attachCustomKeyEventHandler(handleTerminalKey);
    fitAddon.fit();
    const input = terminal.onData((data) => {
      shell?.write(new TextEncoder().encode(data));
    });
    const resized = terminal.onResize(sendTerminalSize);
    resizeObserver = new ResizeObserver(() => {
      if (open && tool === 'shell') fitAddon?.fit();
    });
    resizeObserver.observe(terminalElement);
    void connectShell();
    return () => {
      shell?.close();
      resizeObserver?.disconnect();
      input.dispose();
      resized.dispose();
      terminal?.dispose();
    };
  });
</script>

<svelte:window onkeydown={(event) => open && event.key === 'Escape' && close()} />

<div class="scrim" class:hidden={!open} role="presentation">
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="diagnostics-title">
    <header>
      <div><p class="eyebrow">{t('diagnostics_eyebrow')}</p><h2 id="diagnostics-title">{t('diagnostics_title', { name: vpn.name })}</h2></div>
      <button class="icon-button" aria-label={t('diagnostics_close')} onclick={close}><X size={16} /></button>
    </header>

    <nav aria-label={t('diagnostics_tool')}>
      {#each ['shell', 'ping', 'traceroute', 'curl'] as entry}
        <button class:active={tool === entry} onclick={() => selectTool(entry as typeof tool)}>{t(toolLabels[entry as typeof tool])}</button>
      {/each}
    </nav>

    <section class="shell" class:hidden={tool !== 'shell'}>
      <div
        class="terminal"
        bind:this={terminalElement}
        aria-label={t('diagnostics_terminal')}
      ></div>
    </section>

    {#if tool !== 'shell'}
      <div class="diagnostic">
        <section class="command">
          <label>
            <span>{tool === 'curl' ? t('diagnostics_url') : t('diagnostics_host')}</span>
            <input bind:value={target} placeholder={tool === 'curl' ? 'https://example.com/' : '10.0.0.1'} />
          </label>
          <button class="button" disabled={running || !target.trim()} onclick={runDiagnostic}>
            {running ? t('diagnostics_running') : t('diagnostics_run', { tool: t(toolLabels[tool]) })}
          </button>
        </section>

        <section class="result" aria-live="polite">
          {#if error}<p class="error" role="alert">{error}</p>{/if}
          {#if result}
            <div class="metadata">
              <span>{t('diagnostics_exit', { code: result.exit_code })}</span>
              {#if result.status_code !== null}<span>HTTP {result.status_code}</span>{/if}
              {#if result.content_type}<span>{result.content_type}</span>{/if}
              {#if result.body_bytes}<span>{t('diagnostics_bytes', { count: formatNumber(result.body_bytes) })}</span>{/if}
            </div>
            {#if result.output}<h3>{tool === 'curl' ? t('diagnostics_verbose_output') : t('diagnostics_command_output')}</h3><pre>{result.output}</pre>{/if}
            {#if result.body !== null}
              <h3>{result.body_truncated ? t('diagnostics_response_truncated') : t('diagnostics_response_body')}</h3>
              <pre>{result.body}</pre>
            {:else if result.download_base64}
              <div class="download">
                <p>{t('diagnostics_binary_response')}</p>
                <button class="button secondary" onclick={downloadResponse}>{t('diagnostics_download', { name: result.download_name ?? 'response.bin' })}</button>
              </div>
            {/if}
          {:else if !error}
            <p class="placeholder">{t('diagnostics_empty')}</p>
          {/if}
        </section>
      </div>
    {/if}
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 48; display: grid; place-items: center; padding: 1rem; background: rgba(2, 7, 12, 0.9); backdrop-filter: blur(9px); }
  .scrim.hidden { display: none; }
  .dialog { display: grid; grid-template-rows: auto auto minmax(0, 1fr); width: 100%; height: 100%; min-width: 0; min-height: 0; overflow: hidden; border: 1px solid var(--line-strong); background: var(--panel); box-shadow: 0 1.5rem 6rem rgba(0, 0, 0, 0.58); }
  header { display: flex; align-items: center; justify-content: space-between; padding: 1rem 1.2rem; border-bottom: 1px solid var(--line); }
  h2, h3 { margin: 0; } h2 { font-size: 1.15rem; } h3 { padding: 0.75rem 1rem 0.35rem; color: var(--muted); font-size: 0.68rem; text-transform: uppercase; }
  nav { display: flex; gap: 0.35rem; padding: 0.65rem 1rem; border-bottom: 1px solid var(--line); }
  nav button { padding: 0.4rem 0.65rem; border: 1px solid var(--line-strong); color: var(--muted); background: transparent; }
  nav button.active { border-color: var(--mint); color: var(--mint); background: rgba(73, 229, 180, 0.06); }
  .shell, .result { min-width: 0; min-height: 0; }
  .shell { position: relative; overflow: hidden; background: #050a0f; }
  .shell.hidden { display: none; }
  .terminal { position: absolute; inset: 0; min-width: 0; min-height: 0; padding: 0.75rem; overflow: hidden; box-sizing: border-box; }
  .terminal :global(.xterm) { width: 100%; height: 100%; font-variant-ligatures: none; }
  .terminal :global(.xterm-viewport) { scrollbar-color: var(--line-strong) #050a0f; }
  .diagnostic { display: grid; grid-template-rows: auto minmax(0, 1fr); min-width: 0; min-height: 0; overflow: hidden; }
  .result { overflow: auto; }
  .result pre { max-width: 100%; overflow: auto; background: #050a0f; box-sizing: border-box; }
  pre { margin: 0; padding: 1rem; color: #b8c8d1; font: 0.72rem/1.55 ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; white-space: pre-wrap; overflow-wrap: anywhere; }
  .command { display: flex; align-items: end; gap: 0.8rem; padding: 1rem; border-bottom: 1px solid var(--line); }
  .command label { flex: 1; min-width: 0; } label span { display: block; margin-bottom: 0.35rem; color: var(--muted); font-size: 0.7rem; }
  input:not([type='checkbox']) { width: 100%; min-height: 2.35rem; border: 1px solid var(--line-strong); color: var(--text); background: #071019; padding: 0.45rem 0.6rem; }
  .metadata { display: flex; flex-wrap: wrap; gap: 0.5rem; padding: 0.75rem 1rem; border-bottom: 1px solid var(--line); }
  .metadata span { padding: 0.25rem 0.4rem; border: 1px solid var(--line-strong); color: var(--muted); font-size: 0.66rem; }
  .download, .placeholder, .error { margin: 0; padding: 1rem; } .download p, .placeholder { color: var(--muted); } .error { color: var(--coral); }
  @media (max-width: 640px) { .scrim { padding: 0; } .dialog { height: 100vh; } .command { align-items: stretch; flex-direction: column; } }
</style>
