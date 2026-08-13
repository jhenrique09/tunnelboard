<script lang="ts">
  import { onMount } from 'svelte';
  import { VpnHubClient } from '$lib/api/client';
  import type { PrerequisiteReport, VpnSummary } from '$lib/api/types';
  import PrerequisitePanel from '$lib/components/PrerequisitePanel.svelte';
  import OpenVpnWizard from '$lib/components/OpenVpnWizard.svelte';
  import RouteDialog from '$lib/components/RouteDialog.svelte';
  import VpnCard from '$lib/components/VpnCard.svelte';

  const client = new VpnHubClient();
  let prerequisites = $state<PrerequisiteReport | null>(null);
  let vpns = $state<VpnSummary[]>([]);
  let selectedVpn = $state<VpnSummary | null>(null);
  let showWizard = $state(false);
  let loading = $state(true);
  let checking = $state(false);
  let failure = $state('');

  async function load() {
    loading = true;
    failure = '';
    try {
      await client.system();
      [prerequisites, vpns] = await Promise.all([
        client.prerequisites(),
        client.vpns()
      ]);
    } catch (reason) {
      failure = reason instanceof Error ? reason.message : 'Could not reach the local VPN Hub API.';
    } finally {
      loading = false;
    }
  }

  async function check(deep: boolean) {
    checking = true;
    failure = '';
    try {
      prerequisites = await client.checkPrerequisites(deep);
    } catch (reason) {
      failure = reason instanceof Error ? reason.message : 'Prerequisite check failed.';
    } finally {
      checking = false;
    }
  }

  async function routeSaved() {
    selectedVpn = null;
    vpns = await client.vpns();
  }

  async function vpnCreated() {
    showWizard = false;
    await load();
  }

  onMount(load);
</script>

<svelte:head>
  <title>VPN Hub · Local control plane</title>
  <meta name="description" content="Local OpenVPN routing and observability dashboard" />
</svelte:head>

<div class="shell">
  <aside>
    <a class="brand" href="/" aria-label="VPN Hub home">
      <span>VH</span>
      <strong>VPN HUB</strong>
    </a>
    <nav aria-label="Main navigation">
      <a class="active" href="#dashboard"><i>01</i> Dashboard</a>
      <a href="#prerequisites"><i>02</i> Host checks</a>
      <a href="#routes"><i>03</i> Routes</a>
    </nav>
    <div class="local-note">
      <span></span>
      <div><strong>Local only</strong><small>127.0.0.1 · No cloud</small></div>
    </div>
  </aside>

  <main id="dashboard">
    <header class="topbar">
      <div>
        <p class="eyebrow">OpenVPN control plane</p>
        <h1>Connections</h1>
      </div>
      <button class="button" onclick={() => (showWizard = true)}>
        <span>+</span> Add OpenVPN
      </button>
    </header>

    <div class="content">
      {#if failure}
        <div class="banner" role="alert">
          <div><strong>Local API unavailable</strong><p>{failure}</p></div>
          <button class="button secondary" onclick={load}>Try again</button>
        </div>
      {/if}

      {#if loading}
        <section class="loading-state">
          <span></span><p>Reading local configuration…</p>
        </section>
      {:else}
        <section class="summary" aria-label="Connection summary">
          <div><span>Configured VPNs</span><strong>{vpns.length}</strong></div>
          <div><span>Connected</span><strong>{vpns.filter((vpn) => vpn.status === 'connected').length}</strong></div>
          <div><span>Owned routes</span><strong>{vpns.reduce((count, vpn) => count + vpn.routes.length, 0)}</strong></div>
          <div><span>Host readiness</span><strong class:ok={prerequisites?.ready}>{prerequisites?.ready ? 'Ready' : 'Action needed'}</strong></div>
        </section>

        <section id="routes" class="vpn-section" aria-labelledby="vpn-title">
          <div class="section-heading">
            <div>
              <p class="eyebrow">Isolated tunnels</p>
              <h2 id="vpn-title">Your connections</h2>
            </div>
            <p>Destination ownership is exclusive across VPNs.</p>
          </div>

          {#if vpns.length}
            <div class="vpn-grid">
              {#each vpns as vpn (vpn.id)}
                <VpnCard {vpn} onroutes={(item) => (selectedVpn = item)} />
              {/each}
            </div>
          {:else}
            <div class="empty-state">
              <div class="empty-mark">↗</div>
              <h3>No OpenVPN connections yet</h3>
              <p>The import assistant will keep profiles and credentials on this machine.</p>
              <button class="button" onclick={() => (showWizard = true)}>Add your first OpenVPN</button>
              <small>Profiles and credentials stay under the local project directory.</small>
            </div>
          {/if}
        </section>

        {#if prerequisites}
          <div id="prerequisites">
            <PrerequisitePanel report={prerequisites} busy={checking} oncheck={check} />
          </div>
        {/if}
      {/if}
    </div>
  </main>
</div>

{#if selectedVpn}
  <RouteDialog vpn={selectedVpn} {client} onclose={() => (selectedVpn = null)} onsaved={routeSaved} />
{/if}

{#if showWizard}
  <OpenVpnWizard {client} onclose={() => (showWizard = false)} oncreated={vpnCreated} />
{/if}
