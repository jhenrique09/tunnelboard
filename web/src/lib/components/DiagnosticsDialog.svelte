<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { onMount, tick } from 'svelte';
  import { Terminal } from '@xterm/xterm';
  import { FitAddon } from '@xterm/addon-fit';
  import { ChevronDown, X } from '@lucide/svelte';
  import '@xterm/xterm/css/xterm.css';
  import type { TunnelBoardClient } from '$lib/api/client';
  import type { ShellConnection } from '$lib/api/shellTransport';
  import type {
    DestinationDiagnosis,
    DestinationDiagnosticAction,
    DiagnosticResult,
    DiagnosticTool,
    VpnSummary
  } from '$lib/api/types';
  import { userFacingError } from '$lib/userError';
  import { formatMessage, formatNumber, t, type MessageId } from '$lib/i18n';
  import {
    actionMessages,
    diagnosticDuration,
    evidenceMessages,
    guidedKeyboardAction,
    needsSeparatePort,
    outcomeMessages,
    showsDiagnosticEvidence
  } from '$lib/guidedDiagnostics';

  let { vpn, client, open, initialDestination = '', initialPort = null, onclose, onaction }: {
    vpn: VpnSummary;
    client: TunnelBoardClient;
    open: boolean;
    initialDestination?: string;
    initialPort?: number | null;
    onclose: () => void;
    onaction?: (action: DestinationDiagnosticAction, result: DestinationDiagnosis) => void;
  } = $props();

  let view = $state<'guided' | 'advanced'>('guided');
  let tool = $state<DiagnosticTool | 'shell'>('shell');
  let target = $state('');
  let destination = $state('');
  let destinationPort = $state('');
  let guidedResult = $state<DestinationDiagnosis | null>(null);
  let guidedError = $state('');
  let guidedRunning = $state(false);
  let running = $state(false);
  let result = $state<DiagnosticResult | null>(null);
  let error = $state('');
  let shellState = $state<'connecting' | 'open' | 'closed' | 'failed'>('connecting');
  let shell: ShellConnection | null = null;
  let shellConnectionPending = false;
  let terminalElement = $state<HTMLDivElement>();
  let terminal: Terminal | null = null;
  let fitAddon: FitAddon | null = null;
  $effect(() => {
    if (!open) return;
    destination = initialDestination;
    destinationPort = initialPort === null ? '' : String(initialPort);
  });
  let resizeObserver: ResizeObserver | null = null;
  const toolLabels: Record<DiagnosticTool | 'shell', MessageId> = {
    shell: 'diagnostics_shell', ping: 'diagnostics_ping',
    traceroute: 'diagnostics_traceroute', curl: 'diagnostics_curl'
  };
  const guidedProgress: MessageId[] = [
    'diagnostics_progress_input',
    'diagnostics_progress_ownership',
    'diagnostics_progress_installed',
    'diagnostics_progress_provider',
    'diagnostics_progress_connection',
    'diagnostics_progress_container_dns',
    'diagnostics_progress_container_tcp',
    'diagnostics_progress_host_dns',
    'diagnostics_progress_host_tcp',
    'diagnostics_progress_observed'
  ];

  function writeTerminal(value: string | Uint8Array) {
    terminal?.write(value, () => {
      if (open && view === 'advanced' && tool === 'shell' && terminal) {
        terminal.refresh(0, terminal.rows - 1);
      }
    });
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
  }

  function initializeTerminal() {
    if (terminal || !terminalElement) return;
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
    terminal.onData((data) => {
      shell?.write(new TextEncoder().encode(data));
    });
    terminal.onResize(sendTerminalSize);
    resizeObserver = new ResizeObserver(() => {
      if (open && view === 'advanced' && tool === 'shell') fitAddon?.fit();
    });
    resizeObserver.observe(terminalElement);
  }

  async function activateTerminal(connect: boolean) {
    await tick();
    initializeTerminal();
    requestAnimationFrame(() => {
      fitAddon?.fit();
      if (terminal) terminal.refresh(0, terminal.rows - 1);
      terminal?.focus();
      sendTerminalSize();
      if (connect && !shell) void connectShell();
    });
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

  async function runGuidedDiagnostic() {
    if (!destination.trim() || guidedRunning) return;
    guidedRunning = true;
    guidedResult = null;
    guidedError = '';
    const parsedPort = needsSeparatePort(destination) && destinationPort.trim()
      ? Number(destinationPort)
      : null;
    try {
      guidedResult = await client.diagnoseDestination(vpn.id, destination, parsedPort);
    } catch (reason) {
      guidedError = userFacingError(reason, t('diagnostics_guided_failed'));
    } finally {
      guidedRunning = false;
    }
  }

  async function cancelGuidedDiagnostic() {
    if (!guidedRunning) return;
    try {
      await client.cancelDestinationDiagnostic(vpn.id);
      guidedError = t('diagnostics_cancelled');
    } catch (reason) {
      guidedError = userFacingError(reason, t('diagnostics_guided_failed'));
    }
  }

  function performGuidedAction(action: DestinationDiagnosticAction) {
    if (action.kind === 'retry') {
      void runGuidedDiagnostic();
      return;
    }
    if (action.kind === 'open_advanced_diagnostics') {
      view = 'advanced';
      return;
    }
    if (guidedResult) onaction?.(action, guidedResult);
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
    if (guidedRunning) void client.cancelDestinationDiagnostic(vpn.id);
    onclose();
  }

  $effect(() => {
    if (!open || view !== 'advanced') return;
    void activateTerminal(tool === 'shell');
  });

  onMount(() => {
    return () => {
      shell?.close();
      resizeObserver?.disconnect();
      terminal?.dispose();
    };
  });
</script>

<svelte:window onkeydown={(event) => {
  if (!open) return;
  const action = view === 'guided'
    ? guidedKeyboardAction(event, Boolean(destination.trim()) && !guidedRunning)
    : event.key === 'Escape' ? 'close' : null;
  if (action === 'close') close();
  if (action === 'run') void runGuidedDiagnostic();
}} />

<div class="scrim" class:hidden={!open} role="presentation">
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="diagnostics-title">
    <header>
      <div><p class="eyebrow">{view === 'guided' ? t('diagnostics_guided') : t('diagnostics_eyebrow')}</p><h2 id="diagnostics-title">{t('diagnostics_title', { name: vpn.name })}</h2></div>
      <button class="icon-button" aria-label={t('diagnostics_close')} onclick={close}><X size={16} /></button>
    </header>

    <nav aria-label={t('diagnostics_tool')}>
      <button class:active={view === 'guided'} onclick={() => (view = 'guided')}>{t('diagnostics_guided')}</button>
      <button class:active={view === 'advanced'} onclick={() => (view = 'advanced')}>{t('diagnostics_advanced')}</button>
    </nav>

    {#if view === 'guided'}
      <div class="guided">
        <section class="guided-form">
          <p class="guided-intro" id="guided-description">{t('diagnostics_guided_description')}</p>
          <div class="guided-fields">
            <label>
              <span>{t('diagnostics_destination')}</span>
              <input
                bind:value={destination}
                placeholder="service.example.com"
                autocomplete="off"
                disabled={guidedRunning}
                aria-describedby="guided-description"
              />
            </label>
            {#if needsSeparatePort(destination)}
              <label class="port-field">
                <span>{t('diagnostics_port')}</span>
                <input bind:value={destinationPort} inputmode="numeric" disabled={guidedRunning} placeholder={t('diagnostics_port_optional')} />
              </label>
            {/if}
            {#if guidedRunning}
              <button class="button secondary" onclick={cancelGuidedDiagnostic}>{t('diagnostics_cancel')}</button>
            {:else}
              <button class="button" disabled={!destination.trim()} onclick={runGuidedDiagnostic}>{t(!needsSeparatePort(destination) || destinationPort.trim() ? 'diagnostics_start_tcp' : 'diagnostics_start')}</button>
            {/if}
          </div>
          {#if needsSeparatePort(destination)}
            <button class="port-preset" disabled={guidedRunning} onclick={() => (destinationPort = '1521')}>{t('diagnostics_oracle_port')}</button>
          {/if}
        </section>
        <section class="guided-result" aria-live="polite" aria-busy={guidedRunning}>
          {#if guidedError}<p class="error" role="alert">{guidedError}</p>{/if}
          {#if guidedRunning}
            <p class="placeholder">{t('diagnostics_running')}</p>
            <ol class="stages pending-stages">
              {#each guidedProgress as message}
                <li class="stage stage-not_run">
                  <span class="stage-marker" aria-hidden="true"></span>
                  <p>{t(message)}</p>
                </li>
              {/each}
            </ol>
          {:else if guidedResult}
            <div class:reachable={guidedResult.outcome === 'reachable'} class="outcome outcome-{guidedResult.outcome}">
              <div><small>{t('diagnostics_result')}</small><strong>{t(outcomeMessages[guidedResult.outcome])}</strong></div>
              <code>{guidedResult.destination.display_target}</code>
            </div>
            {#if guidedResult.destination.port !== null}
              <p class="tcp-scope">{t('diagnostics_tcp_scope')}</p>
            {/if}
            <ol class="stages">
              {#each guidedResult.stages as stage}
                <li class="stage stage-{stage.status}">
                  <span class="stage-marker" aria-hidden="true"></span>
                  <div class="stage-card">
                    <p>{formatMessage(stage.message_code, stage.message_arguments)}</p>
                    {#if showsDiagnosticEvidence(stage)}
                      {@const duration = diagnosticDuration(stage.elapsed_ms)}
                      <details open={stage.status === 'failed' || stage.status === 'warning'}>
                        <summary><span>{t('diagnostics_evidence')}</span><ChevronDown size={14} aria-hidden="true" /></summary>
                        <div class="stage-evidence">
                          <div><small>{t('diagnostics_evidence_source')}</small><strong>{t(evidenceMessages[stage.evidence])}</strong></div>
                          {#if duration !== null}
                            <div><small>{t('diagnostics_duration_label')}</small><strong>{duration === 'under_one' ? t('diagnostics_duration_under_one') : t('diagnostics_duration', { count: duration })}</strong></div>
                          {/if}
                        </div>
                      </details>
                    {/if}
                  </div>
                </li>
              {/each}
            </ol>
            {#if guidedResult.primary_action}
              <button class="button primary-action" onclick={() => performGuidedAction(guidedResult!.primary_action!)}>
                {t(actionMessages[guidedResult.primary_action.kind])}
              </button>
            {/if}
          {/if}
        </section>
      </div>
    {:else}
    <div class="advanced">
      <div class="tool-tabs" role="tablist" aria-label={t('diagnostics_tool')}>
        {#each ['shell', 'ping', 'traceroute', 'curl'] as entry}
          <button class:active={tool === entry} onclick={() => selectTool(entry as typeof tool)}>{t(toolLabels[entry as typeof tool])}</button>
        {/each}
      </div>
      {#if tool === 'ping' || tool === 'traceroute'}
        <p class="icmp-scope">{t('diagnostics_icmp_scope')}</p>
      {/if}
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
    {/if}
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 48; display: grid; place-items: center; }
  .scrim.hidden { display: none; }
  .dialog { display: grid; grid-template-rows: auto auto minmax(0, 1fr); width: min(68rem, 100%); height: min(48rem, calc(100vh - 3.5rem)); min-width: 0; min-height: 0; overflow: hidden; }
  header { display: flex; align-items: center; justify-content: space-between; }
  h2, h3 { margin: 0; }
  h3 { padding: 0.75rem 1rem 0.35rem; color: var(--ink3); font-size: 0.75rem; font-weight: 500; }
  nav { display: flex; gap: 0.25rem; padding: 0 1.75rem 0.75rem; border-bottom: 1px solid var(--line); }
  nav button { padding: 0.45rem 0.75rem; border: 0; border-radius: 8px; color: var(--ink2); background: transparent; font-size: 0.82rem; }
  nav button:hover { color: var(--ink); background: var(--sunk); }
  nav button.active { color: var(--acc); background: var(--acc-soft); }
  .advanced { display: flex; flex-direction: column; min-width: 0; min-height: 0; }
  .advanced > .shell, .advanced > .diagnostic { flex: 1; }
  .tool-tabs { display: flex; gap: 0.25rem; padding: 0.6rem 1.75rem; border-bottom: 1px solid var(--line); }
  .tool-tabs button { padding: 0.4rem 0.7rem; border: 0; border-radius: 8px; color: var(--ink2); background: transparent; }
  .tool-tabs button.active { color: var(--acc); background: var(--acc-soft); }
  .guided { min-height: 0; overflow: auto; }
  .guided-form { padding: 1.25rem 1.75rem 1.35rem; border-bottom: 1px solid var(--line); background: color-mix(in srgb, var(--sunk) 45%, var(--card)); }
  .guided-intro { max-width: 42rem; margin: 0 0 1rem; color: var(--ink3); font-size: 0.82rem; line-height: 1.5; text-wrap: pretty; }
  .guided-fields { display: grid; grid-template-columns: minmax(0, 1fr) minmax(10rem, 0.35fr) auto; align-items: end; gap: 0.8rem; }
  .guided-fields label { min-width: 0; }
  .port-preset { display: block; margin-top: .4rem; padding: 0; border: 0; background: transparent; color: var(--acc); font-size: .75rem; text-align: left; }
  .port-preset:disabled { opacity: .5; }
  .tcp-scope, .icmp-scope { margin: .75rem 0; color: var(--ink3); font-size: .8rem; line-height: 1.5; }
  .icmp-scope { margin: 0; padding: .75rem 1.75rem; border-bottom: 1px solid var(--line); }
  .guided-result { max-width: 62rem; margin: 0 auto; padding: 1.25rem 1.75rem 1.75rem; }
  .outcome { display: flex; align-items: center; justify-content: space-between; gap: 1.25rem; padding: 1rem 1.1rem; border: 1px solid var(--line); border-radius: 12px; background: var(--sunk); }
  .outcome div { display: grid; gap: .2rem; }
  .outcome small { color: var(--ink3); font-size: .7rem; font-weight: 500; letter-spacing: .04em; text-transform: uppercase; }
  .outcome strong { line-height: 1.4; }
  .outcome code { max-width: 45%; overflow-wrap: anywhere; color: var(--ink2); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .78rem; text-align: right; }
  .outcome-reachable { border-color: color-mix(in srgb, var(--acc) 55%, var(--line)); }
  .outcome-unreachable { border-color: color-mix(in srgb, var(--danger) 55%, var(--line)); }
  .stages { display: grid; gap: 0.55rem; margin: 1rem 0; padding: 0; list-style: none; }
  .stage { display: grid; grid-template-columns: 0.7rem minmax(0, 1fr); gap: 0.7rem; align-items: start; }
  .stage-marker { width: 0.62rem; height: 0.62rem; margin-top: .9rem; border: 2px solid var(--card); border-radius: 50%; background: var(--ink3); box-shadow: 0 0 0 1px var(--line2); }
  .stage-passed .stage-marker { background: var(--acc); }
  .stage-failed .stage-marker { background: var(--danger); }
  .stage-warning .stage-marker { background: var(--warn); }
  .stage-card { overflow: hidden; border: 1px solid var(--line); border-radius: 10px; background: color-mix(in srgb, var(--sunk) 55%, var(--card)); }
  .stage-failed .stage-card { border-color: color-mix(in srgb, var(--danger) 35%, var(--line)); }
  .stage-warning .stage-card { border-color: color-mix(in srgb, var(--warn) 35%, var(--line)); }
  .stage p { margin: 0; padding: .7rem .8rem; line-height: 1.45; }
  .stage details { border-top: 1px solid var(--line); color: var(--ink3); font-size: 0.75rem; }
  .stage summary { display: flex; align-items: center; justify-content: space-between; padding: .45rem .7rem; cursor: pointer; list-style: none; }
  .stage summary::-webkit-details-marker { display: none; }
  .stage summary:hover { color: var(--ink2); background: var(--card); }
  .stage summary :global(svg) { transition: transform .16s ease; }
  .stage details[open] summary :global(svg) { transform: rotate(180deg); }
  .stage-evidence { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .55rem; padding: .15rem .7rem .7rem; }
  .stage-evidence div { display: grid; gap: .15rem; padding: .55rem .65rem; border-radius: 8px; background: var(--card); }
  .stage-evidence small { color: var(--ink3); font-size: .67rem; }
  .stage-evidence strong { color: var(--ink2); font-size: .75rem; font-weight: 500; }
  .primary-action { margin-left: 1.45rem; }
  .shell, .result { min-width: 0; min-height: 0; }
  .shell { position: relative; overflow: hidden; background: var(--terminal); }
  .shell.hidden { display: none; }
  .terminal { position: absolute; inset: 0; min-width: 0; min-height: 0; padding: 0.75rem; overflow: hidden; box-sizing: border-box; }
  .terminal :global(.xterm) { width: 100%; height: 100%; font-variant-ligatures: none; }
  .terminal :global(.xterm-viewport) { scrollbar-color: var(--line2) var(--terminal); }
  .diagnostic { display: grid; grid-template-rows: auto minmax(0, 1fr); min-width: 0; min-height: 0; overflow: hidden; }
  .result { overflow: auto; }
  .result pre { max-width: 100%; overflow: auto; background: var(--terminal); box-sizing: border-box; }
  pre { margin: 0; padding: 1rem; color: #c7d0d8; font: 0.76rem/1.55 ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; white-space: pre-wrap; overflow-wrap: anywhere; }
  .command { display: flex; align-items: end; gap: 0.8rem; padding: 1rem 1.75rem; border-bottom: 1px solid var(--line); }
  .command label { flex: 1; min-width: 0; }
  label span { display: block; margin-bottom: 0.35rem; color: var(--ink2); font-size: 0.81rem; }
  .metadata { display: flex; flex-wrap: wrap; gap: 0.5rem; padding: 0.75rem 1rem; border-bottom: 1px solid var(--line); }
  .metadata span { padding: 0.3rem 0.5rem; border-radius: 7px; color: var(--ink2); background: var(--sunk); font-size: 0.7rem; }
  .download, .placeholder, .error { margin: 0; padding: 1rem; }
  .download p, .placeholder { color: var(--ink3); }
  .error { color: var(--danger); }
  @media (max-width: 640px) { .dialog { height: calc(100vh - 1.5rem); } .command { align-items: stretch; flex-direction: column; } .guided-fields { grid-template-columns: 1fr; } .outcome { align-items: flex-start; flex-direction: column; } .outcome code { max-width: 100%; text-align: left; } .stage-evidence { grid-template-columns: 1fr; } }
</style>
