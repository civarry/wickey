<script lang="ts">
  import { untrack } from 'svelte';
  import { shortDate, validDate } from '../daterange.ts';
  import type { DateRangeFilterValue, DateRangePreset } from '../daterange.ts';
  import Button from './Button.svelte';
  import Input from './Input.svelte';
  import Popover from './Popover.svelte';
  import SegmentedControl from './SegmentedControl.svelte';

  interface Props {
    range: DateRangePreset;
    from: string;
    to: string;
    onchange: (next: DateRangeFilterValue) => void;
  }
  let { range, from, to, onchange }: Props = $props();

  const PRESETS = [
    { value: 'all', label: 'All time' },
    { value: '24h', label: '24h' },
    { value: '7d', label: '7d' },
    { value: '30d', label: '30d' },
  ];

  let popOpen = $state(false);
  let draftFrom = $state('');
  let draftTo = $state('');
  let popError = $state('');

  $effect(() => {
    if (!popOpen) return;
    untrack(() => {
      draftFrom = from;
      draftTo = to;
      popError = '';
    });
  });

  const customLabel = $derived.by(() => {
    if (range !== 'custom') return 'Custom';
    if (from && to) return from === to ? shortDate(from) : `${shortDate(from)} - ${shortDate(to)}`;
    if (from) return `From ${shortDate(from)}`;
    if (to) return `Until ${shortDate(to)}`;
    return 'Custom';
  });

  function applyCustom(): boolean {
    const f = draftFrom.trim();
    const t = draftTo.trim();
    if (!f && !t) {
      popError = 'Pick a start date, an end date, or both.';
      return false;
    }
    if ((f && !validDate(f)) || (t && !validDate(t))) {
      popError = 'Enter a valid calendar date.';
      return false;
    }
    if (f && t && f > t) {
      popError = 'The start date must be on or before the end date.';
      return false;
    }
    onchange({ range: 'custom', from: f, to: t });
    return true;
  }

  function pickPreset(v: string) {
    if (v === 'custom') return;
    onchange({ range: v as DateRangePreset, from: '', to: '' });
  }

  const options = $derived([...PRESETS, { value: 'custom', label: customLabel, render: customOption }]);
</script>

{#snippet customOption(seg: { class: string; pressed: boolean; disabled: boolean })}
  <Popover bind:open={popOpen} label="Custom date range" onapply={applyCustom}>
    {#snippet trigger(p)}
      <button {...p} disabled={seg.disabled} aria-pressed={seg.pressed} class={seg.class}>{customLabel}</button>
    {/snippet}
    {#snippet children({ close, apply })}
      <div class="flex w-72 flex-col gap-3">
        <Input label="From" type="date" bind:value={draftFrom} optional />
        <Input label="To" type="date" bind:value={draftTo} optional />
        {#if popError}<p role="alert" class="text-[13px] text-danger-text">{popError}</p>{/if}
        <div class="flex items-center justify-between gap-2">
          <Button variant="ghost" size="sm" onclick={() => { onchange({ range: 'all', from: '', to: '' }); close(); }}>Clear</Button>
          <div class="flex gap-2">
            <Button variant="ghost" size="sm" onclick={close}>Cancel</Button>
            <Button variant="primary" size="sm" onclick={apply}>Apply</Button>
          </div>
        </div>
      </div>
    {/snippet}
  </Popover>
{/snippet}

<div class="flex flex-col gap-1.5">
  <span class="text-[13px] font-medium">Date</span>
  <SegmentedControl label="Filter by date" {options} value={range} onchange={pickPreset} />
</div>
