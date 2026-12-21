<script lang="ts">
  import { page } from '$app/stores';
  import { goto } from '$app/navigation';
  import { onDestroy } from 'svelte';
  import { toStore } from 'svelte/store';
  import { createQuery, createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { clients as clientsApi, masks as masksApi } from '$lib/api';
  import type { Client, ClientRole } from '$lib/api';
  import { editLimits, limitKbps } from '$lib/client-edit';
  import { authStore } from '$lib/stores/auth.svelte';
  import QrModal from '$lib/components/QrModal.svelte';
  import ConnectionKeyModal from '$lib/components/ConnectionKeyModal.svelte';
  import { ArrowLeft, Key, QrCode } from 'lucide-svelte';

  // Role assignment / revoke are web-panel ADMIN-only actions (never
  // available over the tunnel); the server enforces this independently
  // (requireReadAccess blocks non-GET for viewers before proxy.ts is reached).
  const isAdmin = $derived(authStore.user?.role === 'admin');
  const ROLES: ClientRole[] = ['user', 'viewer', 'admin'];

  // Route params are always populated when this component is mounted (the
  // [id] segment matched); the `string | undefined` from the index-signature
  // typing is a tsconfig strictness artifact, not a real possibility here.
  const id = $derived($page.params.id as string);
  const qc = useQueryClient();

  // The options object MUST be a store: createQuery wraps a plain value in
  // `readable(...)` (createBaseQuery.ts), which never re-emits, so the key
  // would stay pinned to the id this component first mounted with. On a
  // same-route param change that page then DISPLAYS the old client while the
  // mutations below (which read the current `id` at call time) act on the new
  // one — "Revoke Client" would tombstone the wrong client.
  const query = createQuery(toStore(() => ({
    queryKey: ['client', id],
    queryFn: () => clientsApi.get(id),
  })));

  let form = $state<Partial<Client>>({});
  let initial = $state.raw<Client | null>(null);
  let upload = $state<number | undefined>();
  let download = $state<number | undefined>();
  let priority = $state(0);
  let exitNodeInput = $state('');
  let toast = $state('');
  let toastError = $state(false);

  function seed(data: Client) {
    initial = data;
    form = { ...data };
    priority = data.qos?.priority ?? 0;
    upload = limitKbps(data.qos?.bandwidth_limit_up);
    download = limitKbps(data.qos?.bandwidth_limit_down);
    exitNodeInput = data.exit_node ?? '';
  }

  $effect(() => {
    const data = $query.data;
    if (data?.id === id && initial?.id !== id) seed(data);
  });

  // При фоновом обновлении сравниваем форму с ее исходным снимком.
  // Иначе неизмененные поля затрут правки другого администратора.
  function buildPatch(orig: Client, latest: Client): Parameters<typeof clientsApi.update>[1] {
    const patch: Parameters<typeof clientsApi.update>[1] = {};
    if (form.name !== undefined && form.name !== orig.name) patch.name = form.name;
    if (form.enabled !== undefined && form.enabled !== orig.enabled) patch.enabled = form.enabled;
    if (form.one_time !== undefined && form.one_time !== orig.one_time) patch.one_time = form.one_time;
    if (isAdmin && form.role !== undefined && form.role !== (orig.role ?? 'user')) patch.role = form.role;

    if (isAdmin) {
      const trimmed = exitNodeInput.trim();
      const nextExitNode = trimmed === '' ? null : trimmed;
      if (nextExitNode !== (orig.exit_node ?? null)) patch.exit_node = nextExitNode;
    }

    const qos = editLimits(orig.qos, latest.qos, upload, download, priority);
    if (qos !== undefined) patch.qos = qos;
    return patch;
  }

  const updateMut = createMutation({
    mutationFn: (args: { id: string; patch: Parameters<typeof clientsApi.update>[1] }) => clientsApi.update(args.id, args.patch),
    onSuccess: (updated) => {
      qc.setQueryData(['client', updated.id], updated);
      qc.invalidateQueries({ queryKey: ['clients'] });
      if (updated.id !== id) return;
      seed(updated);
      toast = 'Saved successfully';
      toastError = false;
      setTimeout(() => { toast = ''; }, 3000);
    },
    onError: (e: Error) => {
      toast = e.message;
      toastError = true;
      setTimeout(() => { toast = ''; }, 4000);
    },
  });

  const resetMut = createMutation({
    mutationFn: (clientId: string) => clientsApi.resetDevice(clientId),
    onSuccess: async (_, clientId) => {
      qc.invalidateQueries({ queryKey: ['clients'] });
      await qc.invalidateQueries({ queryKey: ['client', clientId] });
      if (clientId !== id) return;
      if ($query.data?.id === clientId && initial) {
        form.role = $query.data.role;
        form.one_time = $query.data.one_time;
        initial = { ...initial, role: form.role, one_time: form.one_time };
      }
      toast = 'Device reset';
      toastError = false;
      setTimeout(() => { toast = ''; }, 3000);
    },
    onError: (e: Error) => { toast = e.message; toastError = true; setTimeout(() => { toast = ''; }, 4000); },
  });

  const revokeMut = createMutation({
    mutationFn: (clientId: string) => clientsApi.revoke(clientId),
    onSuccess: (_, clientId) => {
      qc.invalidateQueries({ queryKey: ['clients'] });
      qc.removeQueries({ queryKey: ['client', clientId] });
      if (clientId === id) goto('/clients');
    },
    onError: (e: Error) => { toast = e.message; toastError = true; setTimeout(() => { toast = ''; }, 4000); },
  });

  // Per-client active-mask override (server: POST /api/v1/masks/active,
  // CLI: --set-mask). Writes a <mask_dir>/.overrides/<client-id>.mask file —
  // there is no GET endpoint to read the current override back, so the
  // dropdown is write-only (select + apply), same as the CLI.
  const masksQuery = createQuery({ queryKey: ['masks'], queryFn: () => masksApi.list() });
  let selectedMask = $state('');

  const setMaskMut = createMutation({
    mutationFn: (mask: string) => masksApi.setActive(id, mask),
    onSuccess: (res) => {
      toast = `Active mask set to "${res.mask}"`;
      toastError = false;
      setTimeout(() => { toast = ''; }, 3000);
    },
    onError: (e: Error) => {
      toast = e.message;
      toastError = true;
      setTimeout(() => { toast = ''; }, 4000);
    },
  });

  let qrOpen = $state(false);
  let qrData = $state('');
  let connKeyOpen = $state(false);
  let connKey = $state('');
  let keyRequest = 0;
  onDestroy(() => { keyRequest += 1; });
  $effect(() => {
    void id;
    selectedMask = '';
    toast = '';
    keyRequest += 1;
    connKeyOpen = false;
    qrOpen = false;
    connKey = '';
    qrData = '';
  });

  async function loadKey() {
    const res = await clientsApi.connectionKey(id);
    return res.connection_key;
  }

  /** Surface key-fetch failures (403 for viewer role, daemon down) as a
   *  toast — a bare async onclick otherwise dies as an unhandled rejection
   *  with zero UI feedback. */
  function keyError(e: unknown) {
    toast = e instanceof Error ? e.message : 'Failed to load connection key';
    toastError = true;
    setTimeout(() => { toast = ''; }, 4000);
  }

  async function showKey() {
    const request = ++keyRequest;
    try {
      const key = await loadKey();
      if (request !== keyRequest) return;
      qrOpen = false;
      connKey = key;
      connKeyOpen = true;
    } catch (e) { if (request === keyRequest) keyError(e); }
  }

  async function showQr() {
    const request = ++keyRequest;
    try {
      const key = await loadKey();
      if (request !== keyRequest) return;
      connKeyOpen = false;
      qrData = key;
      qrOpen = true;
    } catch (e) { if (request === keyRequest) keyError(e); }
  }

  function formatBytes(b: number): string {
    if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
    if (b < 1024 * 1024 * 1024) return `${(b / 1024 / 1024).toFixed(1)} MB`;
    return `${(b / 1024 / 1024 / 1024).toFixed(2)} GB`;
  }
</script>

<div class="max-w-2xl space-y-6">
  <div class="flex items-center gap-3">
    <button onclick={() => goto('/clients')} class="text-gray-400 hover:text-gray-600 dark:hover:text-gray-200">
      <ArrowLeft size={20} />
    </button>
    <h1 class="text-2xl font-bold text-gray-900 dark:text-white">
      {$query.data?.name ?? 'Client'}
    </h1>
  </div>

  {#if toast}
    <div class="p-3 rounded-lg text-sm {toastError ? 'bg-red-50 dark:bg-red-900/20 text-red-700 dark:text-red-400 border border-red-200 dark:border-red-800' : 'bg-green-50 dark:bg-green-900/20 text-green-700 dark:text-green-400 border border-green-200 dark:border-green-800'}">
      {toast}
    </div>
  {/if}

  {#if $query.isLoading}
    <div class="flex justify-center py-12">
      <div class="w-8 h-8 border-2 border-indigo-500 border-t-transparent rounded-full animate-spin"></div>
    </div>
  {:else if $query.data?.id === id && initial?.id === id}
    <form
      onsubmit={(e) => { e.preventDefault(); if (isAdmin && initial?.id === id && $query.data?.id === id) $updateMut.mutate({ id, patch: buildPatch(initial, $query.data) }); }}
      class="bg-white dark:bg-gray-800 rounded-xl p-6 border border-gray-200 dark:border-gray-700 space-y-5"
    >
      <fieldset class="space-y-5" disabled={!isAdmin || $updateMut.isPending || $resetMut.isPending}>
        <h2 class="text-base font-semibold text-gray-900 dark:text-white">{isAdmin ? 'Edit Client' : 'Client Details'}</h2>

        <div>
          <label class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1" for="cname">Name</label>
          <input
            id="cname"
            type="text"
            bind:value={form.name}
            class="w-full px-3 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-white text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
          />
        </div>

        <div class="flex items-center gap-6">
          <label class="flex items-center gap-2 cursor-pointer">
            <input type="checkbox" bind:checked={form.enabled} class="rounded" />
            <span class="text-sm text-gray-700 dark:text-gray-300">Enabled</span>
          </label>
          <label class="flex items-center gap-2 cursor-pointer">
            <input type="checkbox" bind:checked={form.one_time} class="rounded" />
            <span class="text-sm text-gray-700 dark:text-gray-300">One-time use</span>
          </label>
        </div>

        {#if isAdmin}
          <div>
            <label class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1" for="crole">Role</label>
            <select
              id="crole"
              bind:value={form.role}
              class="w-full px-3 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-white text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
            >
              {#each ROLES as r (r)}
                <option value={r}>{r}</option>
              {/each}
            </select>
          </div>

          <div>
            <label class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1" for="cexit">Exit node</label>
            <input
              id="cexit"
              type="text"
              bind:value={exitNodeInput}
              placeholder="host:port (empty = use pool default)"
              class="w-full px-3 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-white text-sm font-mono focus:outline-none focus:ring-2 focus:ring-indigo-500"
            />
            <p class="text-xs text-gray-500 dark:text-gray-400 mt-1">
              Overrides the pool's global default exit node for this client only. Takes effect live — no restart needed. Leave empty to fall back to the global default.
            </p>
          </div>
        {/if}

        <div>
          <label for="qos-priority" class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">Traffic priority</label>
          <select id="qos-priority" bind:value={priority} class="w-full px-3 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-white text-sm">
            <option value={1}>High (4 shares)</option>
            <option value={0}>Normal (2 shares)</option>
            <option value={2}>Low (1 share)</option>
          </select>
          <p class="mt-1 text-xs text-gray-500">Applies when clients compete for the same server tunnel queue. Bandwidth limits still apply.</p>
        </div>

        <div class="grid grid-cols-2 gap-4">
          <div>
            <label class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1" for="bw-up">Upload limit (kbps)</label>
            <input
              id="bw-up"
              type="number"
              bind:value={upload}
              step="0.008"
              min="0"
              class="w-full px-3 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-white text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
              placeholder="unlimited"
            />
          </div>
          <div>
            <label class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1" for="bw-dn">Download limit (kbps)</label>
            <input
              id="bw-dn"
              type="number"
              bind:value={download}
              step="0.008"
              min="0"
              class="w-full px-3 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-white text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
              placeholder="unlimited"
            />
          </div>
        </div>

        {#if isAdmin}
          <button
            type="submit"
            disabled={$updateMut.isPending}
            class="px-4 py-2 bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white rounded-lg text-sm font-medium transition-colors"
          >
            {$updateMut.isPending ? 'Saving...' : 'Save'}
          </button>
        {/if}
      </fieldset>
    </form>

    <div class="bg-white dark:bg-gray-800 rounded-xl p-6 border border-gray-200 dark:border-gray-700">
      <h2 class="text-base font-semibold text-gray-900 dark:text-white mb-4">Statistics</h2>
      <dl class="grid grid-cols-2 gap-4 text-sm">
        <div>
          <dt class="text-gray-500 dark:text-gray-400">Bytes In</dt>
          <dd class="font-medium text-gray-900 dark:text-white mt-0.5">{formatBytes($query.data.stats.bytes_in)}</dd>
        </div>
        <div>
          <dt class="text-gray-500 dark:text-gray-400">Bytes Out</dt>
          <dd class="font-medium text-gray-900 dark:text-white mt-0.5">{formatBytes($query.data.stats.bytes_out)}</dd>
        </div>
        <div>
          <dt class="text-gray-500 dark:text-gray-400">Total Connections</dt>
          <dd class="font-medium text-gray-900 dark:text-white mt-0.5">{$query.data.stats.total_connections}</dd>
        </div>
        <div>
          <dt class="text-gray-500 dark:text-gray-400">Last Connected</dt>
          <dd class="font-medium text-gray-900 dark:text-white mt-0.5">
            {$query.data.stats.last_connected ? new Date($query.data.stats.last_connected).toLocaleString() : '—'}
          </dd>
        </div>
      </dl>
    </div>

    {#if isAdmin}
      <div class="bg-white dark:bg-gray-800 rounded-xl p-6 border border-gray-200 dark:border-gray-700 space-y-4">
        <h2 class="text-base font-semibold text-gray-900 dark:text-white">Connection Key</h2>
        <div class="flex gap-3">
          <button
            onclick={showKey}
            class="flex items-center gap-2 px-4 py-2 border border-gray-300 dark:border-gray-600 text-gray-700 dark:text-gray-300 rounded-lg text-sm hover:bg-gray-50 dark:hover:bg-gray-700"
          >
            <Key size={16} />
            Show Key
          </button>
          <button
            onclick={showQr}
            class="flex items-center gap-2 px-4 py-2 border border-gray-300 dark:border-gray-600 text-gray-700 dark:text-gray-300 rounded-lg text-sm hover:bg-gray-50 dark:hover:bg-gray-700"
          >
            <QrCode size={16} />
            QR Code
          </button>
        </div>
      </div>

      <div class="bg-white dark:bg-gray-800 rounded-xl p-6 border border-gray-200 dark:border-gray-700 space-y-3">
        <h2 class="text-base font-semibold text-gray-900 dark:text-white">Active Mask Override</h2>
        <p class="text-sm text-gray-500 dark:text-gray-400">Force this client's traffic-mimicry mask, overriding its normal selection.</p>
        <div class="flex gap-3">
          <select
            bind:value={selectedMask}
            class="flex-1 px-3 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-white text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
          >
            <option value="" disabled selected>Select mask…</option>
            {#each ($masksQuery.data ?? []) as mask (mask.id)}
              <option value={mask.id}>{mask.id}{mask.generated ? ' (auto)' : ''}</option>
            {/each}
          </select>
          <button
            onclick={() => { if (selectedMask) $setMaskMut.mutate(selectedMask); }}
            disabled={!selectedMask || $setMaskMut.isPending}
            class="px-4 py-2 bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white rounded-lg text-sm font-medium"
          >
            {$setMaskMut.isPending ? 'Applying…' : 'Apply'}
          </button>
        </div>
      </div>

      <div class="bg-white dark:bg-gray-800 rounded-xl p-6 border border-gray-200 dark:border-gray-700 border-red-200 dark:border-red-900">
        <h2 class="text-base font-semibold text-red-600 dark:text-red-400 mb-2">Danger Zone</h2>
        <p class="text-sm text-gray-500 dark:text-gray-400 mb-4">Reset device binding — the next device to connect will be bound.</p>
        <button
          onclick={() => { if (confirm('Reset device binding?')) $resetMut.mutate(id); }}
          disabled={$resetMut.isPending || $updateMut.isPending}
          class="px-4 py-2 bg-red-600 hover:bg-red-700 disabled:opacity-50 text-white rounded-lg text-sm font-medium"
        >
          {$resetMut.isPending ? 'Resetting...' : 'Reset Device'}
        </button>

        <div class="mt-6 pt-6 border-t border-red-200 dark:border-red-900">
          <p class="text-sm text-gray-500 dark:text-gray-400 mb-4">Revoke access permanently and disconnect active sessions on this server.</p>
          <button
            onclick={() => { if (confirm('Permanently revoke and disconnect this client? This cannot be undone.')) $revokeMut.mutate(id); }}
            disabled={$revokeMut.isPending}
            class="px-4 py-2 bg-red-600 hover:bg-red-700 disabled:opacity-50 text-white rounded-lg text-sm font-medium"
          >
            {$revokeMut.isPending ? 'Revoking...' : 'Revoke Client'}
          </button>
        </div>
      </div>
    {/if}
  {/if}
</div>

<QrModal open={qrOpen} data={qrData} title="Connection QR" onClose={() => { qrOpen = false; }} />
<ConnectionKeyModal open={connKeyOpen} connectionKey={connKey} onClose={() => { connKeyOpen = false; }} />
