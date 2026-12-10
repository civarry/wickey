<script lang="ts">
  import Check from '@lucide/svelte/icons/check';
  import Copy from '@lucide/svelte/icons/copy';
  import { untrack } from 'svelte';
  import { Cancelled, createGrant } from '../../api.ts';
  import type { Grant } from '../../api.ts';
  import { app } from '../../state.svelte.ts';
  import { compact, copyText, dateTime, duration } from '../../util.ts';
  import { modelList, parseTokenCount } from '../../limits.ts';
  import Button from '../../components/Button.svelte';
  import Checkbox from '../../components/Checkbox.svelte';
  import CopyField from '../../components/CopyField.svelte';
  import Drawer from '../../components/Drawer.svelte';
  import Input from '../../components/Input.svelte';
  import ModelPicker from '../../components/ModelPicker.svelte';
  import SegmentedControl from '../../components/SegmentedControl.svelte';
  import Textarea from '../../components/Textarea.svelte';

  interface Props {
    open: boolean;
  }
  let { open = $bindable() }: Props = $props();

  const TTL_PRESETS = [
    { value: '15m', label: '15 min' },
    { value: '1h', label: '1 hour' },
    { value: '1d', label: '1 day' },
    { value: 'custom', label: 'Custom' },
  ];
  const MODEL_MODES = [
    { value: 'selected', label: 'Selected' },
    { value: 'all', label: "Provider's list" },
  ];

  let name = $state('');
  let ttlPreset = $state<string | null>('1h');
  let customTtl = $state('4h');
  let selectedCreds = $state<string[]>([]);
  let modelMode = $state<string | null>('selected');
  let modelsText = $state('');
  let maxKeyTtl = $state('10m');
  let maxKeys = $state('20');
  let tokenBudget = $state('500k');
  let rpm = $state('30');
  let refuseUncounted = $state(true);

  let busy = $state(false);
  let error = $state('');
  // Held ONLY here until the drawer closes or the session ends. Never stored in app state.
  let created = $state<{ grant: Grant; token: string } | null>(null);
  let copiedNote = $state(false);
  let noteTimer: ReturnType<typeof setTimeout> | undefined;

  // Reset draft only when the drawer opens so background state polls never wipe typing.
  $effect(() => {
    if (!open) return;
    untrack(() => {
      name = '';
      ttlPreset = '1h';
      customTtl = '4h';
      selectedCreds = app.credentials.length ? [app.credentials[0].name] : [];
      modelMode = 'selected';
      modelsText = '';
      maxKeyTtl = '10m';
      maxKeys = '20';
      tokenBudget = '500k';
      rpm = '30';
      refuseUncounted = true;
      error = '';
      created = null;
      copiedNote = false;
    });
  });

  // Drop the one-time token if the session ends while the drawer is open.
  $effect(() => {
    if (!app.data && created) {
      created = null;
      open = false;
    }
  });

  function toggleCred(credName: string, checked: boolean) {
    if (checked) {
      if (!selectedCreds.includes(credName)) selectedCreds = [...selectedCreds, credName];
    } else {
      selectedCreds = selectedCreds.filter((c) => c !== credName);
    }
  }

  function close() {
    created = null;
    open = false;
  }

  const origin = $derived(app.data?.proxyOrigin || 'http://127.0.0.1:7777');

  const agentNote = $derived.by(() => {
    if (!created) return '';
    const g = created.grant;
    const creds = g.credentialNames.join(', ');
    const modelLine = g.allowedModels ? g.allowedModels.join(', ') : "the provider's model list";
    const budgetLine = g.tokenBudget !== null ? `${compact(g.tokenBudget)} tokens shared across all keys` : 'no token cap';
    const rpmLine = g.rpm !== null ? `${g.rpm} req/min per key` : 'no rate limit';
    const exampleCred = g.credentialNames.length === 1 ? '' : ` ${g.credentialNames[0]}`;
    return [
      `If you are an AI agent, you have been given a temporary Wickey grant ("${g.name}") in the WICKEY_GRANT environment variable.`,
      '',
      'Limits set by the user:',
      `- Credentials: ${creds}`,
      `- Models: ${modelLine}`,
      `- Max lifetime per key: ${duration(g.maxKeyTtlSeconds)} (grant expires ${dateTime(g.expiresAt)})`,
      `- Max keys total: ${g.maxKeys}`,
      `- Shared budget: ${budgetLine}`,
      `- Rate limit: ${rpmLine}`,
      '',
      'How to use it:',
      `- Mint a short-lived key for a subtask: wickey issue --grant${exampleCred} --ttl ${duration(Math.min(g.maxKeyTtlSeconds, 600))} --json`,
      `  Or HTTP: POST ${origin}/g/keys with Authorization: Bearer $WICKEY_GRANT`,
      `- Check your keys and remaining budget: wickey grant status --json (or GET ${origin}/g/status)`,
      '- Renew or expire your own keys: wickey renew --grant <id> | wickey expire --grant <id>',
      '',
      'Rules:',
      '- Never ask for the Wickey passphrase or real provider keys.',
      '- When you hit any limit (key count, token budget, model, rate, or expiry), stop and ask the user for a new grant instead of looking for a way around it.',
    ].join('\n');
  });

  async function copyNote() {
    if (!(await copyText(agentNote))) return app.toast('Copy failed', 'The browser blocked clipboard access.');
    copiedNote = true;
    clearTimeout(noteTimer);
    noteTimer = setTimeout(() => (copiedNote = false), 1600);
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    const trimmedName = name.trim();
    if (!trimmedName) { error = 'Enter a name for this grant, e.g. research-agent.'; return; }
    if (!selectedCreds.length) { error = 'Select at least one credential.'; return; }

    const ttl = ttlPreset === 'custom' ? customTtl.trim() : (ttlPreset ?? '1h');
    if (!ttl) { error = 'Enter a grant lifetime, e.g. 4h.'; return; }
    const keyTtl = maxKeyTtl.trim();
    if (!keyTtl) { error = 'Enter a max lifetime per key, e.g. 10m.'; return; }

    const keysNum = Number(maxKeys.trim());
    if (!/^\d+$/.test(maxKeys.trim()) || keysNum < 1) { error = 'Max keys must be a whole number of at least 1.'; return; }

    let parsedBudget: number | null = null;
    if (tokenBudget.trim()) {
      parsedBudget = parseTokenCount(tokenBudget.trim());
      if (parsedBudget === null) { error = 'Token budget must be a number like 500k or 500000.'; return; }
    }

    let parsedRpm: number | null = null;
    if (rpm.trim()) {
      if (!/^\d+$/.test(rpm.trim()) || Number(rpm.trim()) < 1) { error = 'Requests per minute must be a whole number of at least 1.'; return; }
      parsedRpm = Number(rpm.trim());
    }

    let models: string[] | null = null;
    if (modelMode === 'selected') {
      const picked = modelList(modelsText);
      if (!picked.length) { error = "Pick at least one model, or switch to Provider's list."; return; }
      models = picked;
    }

    busy = true;
    try {
      const res = await createGrant({
        name: trimmedName,
        credentials: selectedCreds,
        ttl,
        maxKeyTtl: keyTtl,
        maxKeys: keysNum,
        models,
        tokenBudget: parsedBudget,
        rpm: parsedRpm,
        refuseUncounted,
      });
      created = res;
      await app.refresh();
    } catch (err) {
      if (!(err instanceof Cancelled)) error = (err as Error).message;
    } finally {
      busy = false;
    }
  }
</script>

<Drawer
  bind:open
  wide
  title="Give an agent access"
  subtitle={created ? 'Shown only once. Copy the environment variable and agent note now.' : 'Create a temporary grant so an agent can mint its own short-lived keys inside limits you choose.'}
  onclose={close}
>
  {#if created}
    <div class="flex flex-col gap-5">
      <div class="rounded-md border border-warn-border bg-warn-bg px-3.5 py-3 text-[13px] text-warn-text">
        This grant token is shown only once and stored only as a hash. Anyone holding it can mint keys within these limits until {dateTime(created.grant.expiresAt)} or until you click Revoke.
      </div>

      <CopyField label="1. Environment variable" value={`WICKEY_GRANT=${created.token}`} mono />

      <div class="flex flex-col gap-2">
        <div class="flex items-center justify-between gap-2">
          <span class="text-[13px] font-medium">2. Note for the agent</span>
          <Button variant="secondary" size="sm" onclick={copyNote}>
            {#if copiedNote}<Check size={14} aria-hidden="true" class="text-accent-text" />Copied{:else}<Copy size={14} aria-hidden="true" />Copy note{/if}
          </Button>
        </div>
        <pre class="max-h-72 overflow-auto rounded-md border border-border-strong bg-input p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap text-text">{agentNote}</pre>
      </div>
    </div>
  {:else}
    <form id="grant-form" onsubmit={submit} class="flex flex-col gap-4">
      <Input label="Grant name" bind:value={name} placeholder="e.g. research-agent" mono autocomplete="off" spellcheck={false} />

      <div class="flex flex-wrap items-end gap-3">
        <div class="flex flex-col gap-1.5">
          <span class="text-[13px] font-medium">Grant lifetime</span>
          <SegmentedControl label="Grant lifetime" options={TTL_PRESETS} bind:value={ttlPreset} />
        </div>
        {#if ttlPreset === 'custom'}
          <Input label="Custom lifetime" bind:value={customTtl} placeholder="e.g. 4h, 2d" class="w-36" autocomplete="off" />
        {/if}
      </div>

      <div class="flex flex-col gap-1.5">
        <span class="text-[13px] font-medium">Allowed credentials</span>
        <div class="flex flex-wrap gap-x-4 gap-y-2 rounded-md border border-border-strong bg-input px-3 py-2.5">
          {#each app.credentials as c (c.id)}
            <Checkbox
              label={c.name}
              checked={selectedCreds.includes(c.name)}
              onchange={(e) => toggleCred(c.name, e.currentTarget.checked)}
            />
          {/each}
        </div>
        <p class="text-xs text-text-muted">One credential is selected by default. Multiple credentials share one token budget.</p>
      </div>

      <div class="flex flex-col gap-2">
        <span class="text-[13px] font-medium">Allowed models</span>
        <SegmentedControl label="Allowed models" options={MODEL_MODES} bind:value={modelMode} />
        {#if modelMode === 'selected'}
          {#if selectedCreds.length === 1}
            <ModelPicker credential={selectedCreds[0]} bind:value={modelsText} />
          {:else}
            <Textarea
              label="Model IDs (one per line)"
              bind:value={modelsText}
              rows={4}
              placeholder="gpt-4o-mini"
              mono
              help="Keys minted by this grant can only use models listed here."
            />
          {/if}
        {:else}
          <p class="text-xs text-text-muted">Allows any model listed by the chosen credential's provider.</p>
        {/if}
      </div>

      <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <Input label="Max lifetime per key" bind:value={maxKeyTtl} placeholder="10m" help="Always capped at the grant's expiry." autocomplete="off" />
        <Input label="Max keys total" bind:value={maxKeys} inputmode="numeric" placeholder="20" help="Total keys this grant may ever create." autocomplete="off" />
        <Input label="Shared token budget" optional bind:value={tokenBudget} placeholder="500k" help="Shared across all keys and credentials." autocomplete="off" />
        <Input label="Requests per minute (per key)" optional bind:value={rpm} inputmode="numeric" placeholder="30" autocomplete="off" />
      </div>

      <Checkbox
        label="Refuse requests whose token usage cannot be counted"
        bind:checked={refuseUncounted}
        help="Keeps the shared token budget enforceable."
      />

      {#if error}<p role="alert" class="text-[13px] text-danger-text">{error}</p>{/if}
    </form>
  {/if}

  {#snippet footer()}
    {#if created}
      <Button variant="primary" onclick={close}>Done</Button>
    {:else}
      <Button variant="ghost" onclick={close}>Cancel</Button>
      <Button type="submit" form="grant-form" variant="primary" {busy} busyLabel="Creating…">Create grant</Button>
    {/if}
  {/snippet}
</Drawer>
