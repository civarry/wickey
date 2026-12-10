<script lang="ts">
  import KeyRound from '@lucide/svelte/icons/key-round';
  import ShieldOff from '@lucide/svelte/icons/shield-off';
  import Trash2 from '@lucide/svelte/icons/trash-2';
  import { Cancelled, deleteGrant, revokeGrant } from '../../api.ts';
  import type { Grant } from '../../api.ts';
  import { app } from '../../state.svelte.ts';
  import { compact, duration } from '../../util.ts';
  import Badge from '../../components/Badge.svelte';
  import Button from '../../components/Button.svelte';
  import Card from '../../components/Card.svelte';
  import Tooltip from '../../components/Tooltip.svelte';

  interface Props {
    oncreate: () => void;
  }
  let { oncreate }: Props = $props();

  let revokingId = $state<string | null>(null);

  function badgeOf(g: Grant): { status: 'active' | 'expired' | 'tampered' | 'review' | 'limit' | 'neutral'; label?: string; tip: string } {
    if (!g.integrityOk || !g.usage.ok) {
      return { status: 'tampered', tip: 'This grant failed its integrity check (edited outside Wickey) and is refused.' };
    }
    if (g.rollbackFlagged) {
      return { status: 'review', tip: 'This grant went back to an older version (database restored or edited) and is refused.' };
    }
    const st = app.grantStatusOf(g);
    if (st === 'revoked') return { status: 'neutral', label: 'Revoked', tip: 'Revoked. Every key created by this grant has stopped working.' };
    if (st === 'expired') return { status: 'expired', tip: 'Expired. Every key created by this grant has stopped working.' };
    const used = g.usage.tokensIn + g.usage.tokensOut;
    if ((g.tokenBudget !== null && used >= g.tokenBudget) || g.usage.keysCreated >= g.maxKeys) {
      return { status: 'limit', tip: 'Limit reached. This grant cannot mint or spend further.' };
    }
    return { status: 'active', tip: '' };
  }

  function expiryText(g: Grant): string {
    const st = app.grantStatusOf(g);
    if (st === 'revoked') return 'Revoked';
    if (st === 'expired') return `Expired ${duration((app.now - g.expiresAt) / 1000)} ago`;
    return `Expires in ${duration((g.expiresAt - app.now) / 1000)}`;
  }

  async function doRevoke(g: Grant) {
    revokingId = g.id;
    try {
      const res = await revokeGrant(g.id);
      await app.refresh();
      app.toast(`Grant "${g.name}" revoked`, res.revokedKeys > 0 ? `${res.revokedKeys} active key${res.revokedKeys === 1 ? '' : 's'} stopped immediately.` : 'This grant can no longer be used.');
    } catch (err) {
      if (!(err instanceof Cancelled)) app.toast('Revoke failed', (err as Error).message);
    } finally {
      revokingId = null;
    }
  }

  function askDelete(g: Grant) {
    app.confirm({
      tone: 'danger',
      action: 'Delete grant',
      title: `Delete grant "${g.name}"?`,
      body: `This deletes the grant and all ${g.usage.keysCreated} key${g.usage.keysCreated === 1 ? '' : 's'} it created. This can't be undone.`,
      run: async () => {
        await deleteGrant(g.id);
        await app.refresh();
        app.toast(`Grant "${g.name}" deleted`, 'All keys it created were removed.');
      },
    });
  }
</script>

{#if app.grants.length > 0}
  <Card id="grants" class="scroll-mt-4">
    {#snippet header()}
      <div class="flex min-w-0 items-center gap-2.5">
        <h2 id="grants-heading" class="text-[15px] font-semibold">Agent grants</h2>
        <span class="text-xs text-text-muted">{app.grants.filter((g) => app.grantStatusOf(g) === 'active').length} active</span>
      </div>
    {/snippet}
    {#snippet actions()}
      <Button variant="secondary" size="sm" disabled={app.credentials.length === 0} onclick={oncreate}>
        <KeyRound size={14} aria-hidden="true" />Give an agent access
      </Button>
    {/snippet}

    <div class="divide-y divide-border">
      {#each app.grants as g (g.id)}
        {@const b = badgeOf(g)}
        {@const st = app.grantStatusOf(g)}
        {@const used = g.usage.tokensIn + g.usage.tokensOut}
        {@const nearBudget = g.tokenBudget !== null && used >= g.tokenBudget * 0.8}
        <div class="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
          <div class="flex min-w-0 flex-col gap-1">
            <div class="flex flex-wrap items-center gap-2">
              <span class="font-medium text-sm">{g.name}</span>
              <span class="font-mono text-xs text-text-muted">{g.maskedToken}</span>
              {#if b.tip}
                <Tooltip text={b.tip} focusable><Badge status={b.status} label={b.label} /></Tooltip>
              {:else}
                <Badge status={b.status} label={b.label} />
              {/if}
            </div>
            <div class="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-text-muted">
              <span>{g.credentialNames.join(', ')}</span>
              <span>·</span>
              <span>{g.usage.keysCreated}/{g.maxKeys} keys</span>
              <span>·</span>
              <span class={nearBudget ? 'text-warn-text' : ''}>
                {g.tokenBudget !== null ? `${compact(used)} / ${compact(g.tokenBudget)} tok` : `${compact(used)} tok`}
              </span>
              <span>·</span>
              <span>{expiryText(g)}</span>
            </div>
          </div>

          <div class="flex items-center gap-1.5">
            {#if st === 'active'}
              <Tooltip text="Revoke this grant and stop every key it created immediately.">
                <Button variant="danger" size="sm" busy={revokingId === g.id} busyLabel="Revoking…" onclick={() => doRevoke(g)}>
                  <ShieldOff size={14} aria-hidden="true" />Revoke
                </Button>
              </Tooltip>
            {/if}
            <Button variant="ghost" size="sm" iconOnly aria-label={`Delete grant ${g.name}`} onclick={() => askDelete(g)}>
              <Trash2 size={14} aria-hidden="true" />
            </Button>
          </div>
        </div>
      {/each}
    </div>
  </Card>
{/if}
