<script>
	import { untrack } from 'svelte';
	import { app, attempt, decide, follows, get, lines, link, may, place, tell } from '../lib/state.svelte.js';
	import { clean, moment, reason } from '../lib/text.js';

	const LONGEST = 500;
	let form = $state({ name: '', client: '', status: '', limit: 200 });
	let rows = $state.raw([]);
	let live = $state(false);
	let busy = $state(false);
	let stop = new AbortController();
	let last = 0;

	async function search(automatic) {
		stop.abort();
		const mine = (stop = new AbortController());
		busy = true;
		rows = [];
		await attempt(() =>
			lines('/v1/queries', { parameters: { ...form, follow: live || null }, signal: mine.signal, automatic }, (found) => {
				if (mine !== stop) return;
				rows = [...found.reverse().map((row) => ({ ...row, id: ++last })), ...rows].slice(0, Math.max(LONGEST, form.limit));
				if (live) busy = false;
			})
		);
		if (mine !== stop) return;
		busy = false;
		// Neither this page nor its visibility has ended it.
		if (live && !mine.signal.aborted) {
			live = false;
			tell('The live view has ended.', { wrong: true });
			// Perhaps because the session has ended. Then the login appears.
			get('/v1/session', { automatic: true }).catch(() => {});
		}
	}
	function submit(event) {
		event.preventDefault();
		search();
	}
	// Links from other pages name what they want to see.
	$effect(() => {
		const { name = '', client = '', status = '' } = place.query;
		untrack(() => {
			Object.assign(form, { name, client, status });
			search();
		});
		return () => stop.abort();
	});
	// Nobody looks: a live view would only take a place.
	function seen() {
		if (!live) return;
		if (document.hidden) stop.abort();
		else search(true);
	}
</script>

<svelte:document onvisibilitychange={seen} />

<form class="bar card" onsubmit={submit}>
	<label>Name contains <input spellcheck="false" autocomplete="off" bind:value={form.name} /></label>
	<label>Device <input spellcheck="false" autocomplete="off" placeholder="192.168.1.20" bind:value={form.client} /></label>
	<label>Result
		<select bind:value={form.status}>
			<option value="">all</option>
			{#each ['forwarded', 'cached', 'blocked', 'local', 'redirected', 'failed'] as status (status)}<option>{status}</option>{/each}
		</select>
	</label>
	<label>Up to <select bind:value={form.limit}>{#each [50, 200, 1000, 5000] as limit (limit)}<option value={limit}>{limit}</option>{/each}</select></label>
	<button class="main">Search</button>
	<label class="check"><input type="checkbox" bind:checked={live} onchange={() => search()} /> Live</label>
	{#if busy}<span role="status">Searching …</span>{:else if live}<span class="tag allowed">live</span>{/if}
</form>

<div class="scroll">
	<table>
		<thead><tr><th>Time</th><th>Device</th><th>Name</th><th>Type</th><th>Result</th><th>Why</th><th>ms</th><th></th></tr></thead>
		<tbody>
			{#each rows as row (row.id)}
				<tr>
					<td class="time">{moment(row.time)}</td>
					<td class="mono device">{row.client ? clean(row.client) : 'hidden'}</td>
					<td class="mono name">{row.name ? clean(row.name) : 'hidden'}</td>
					<td>{clean(row.type)}</td>
					<td><span class="tag {row.status}">{clean(row.status)}</span></td>
					<td>{reason(row.reason)}</td>
					<td class="number">{(row.micros / 1000).toFixed(1)}</td>
					<td class="actions">
						{#if row.name}
							{#if row.client}<a class="button" href={link('explain', { name: row.name, type: row.type, client: row.client })}>Explain</a>{/if}
							{#if may('administrator') && app.config && !follows()}
								<!-- Private addresses from public servers stay out, also for allowed names. -->
								{#if row.reason.kind === 'private-address'}{:else if row.status === 'blocked'}<button onclick={() => attempt(() => decide(row, 'allow'))}>Allow</button>
								{:else}<button onclick={() => attempt(() => decide(row, 'block'))}>Block</button>{/if}
							{/if}
						{/if}
					</td>
				</tr>
			{/each}
		</tbody>
	</table>
</div>
{#if !rows.length && !busy}<p class="empty">No query matches.</p>{/if}
