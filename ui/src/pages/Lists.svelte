<script>
	import Entries from '../lib/Entries.svelte';
	import { app, attempt, change, get, loadConfig, may, newest, post, tell } from '../lib/state.svelte.js';
	import { clean, moment, number } from '../lib/text.js';

	const DAYS = ['daily', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
	let status = $state(null);
	let results = $state(null);
	let busy = $state(false);
	let day = $state('');
	let time = $state('');

	const load = newest(() => get('/v1/status'), (now) => (status = now));
	// Again after each change of the configuration.
	$effect(() => {
		void app.config?.base;
		attempt(load);
	});
	const planned = $derived(app.config?.settings.updates?.lists ?? 'Sun 03:00');
	$effect(() => {
		[day, time = '03:00'] = planned.split(' ');
	});
	const copy = (name) => status?.lists.find((list) => list.name === name)?.copy;
	const waiting = $derived(results?.lists.some(([, outcome]) => outcome.result === 'needs-confirmation'));

	async function update(confirm) {
		busy = true;
		await attempt(async () => {
			results = await post('/v1/lists/update', { parameters: { confirm: confirm || null } });
			if (may('administrator')) await loadConfig();
			if (results.applied) tell(`Version ${results.applied.version} is active.`);
			await load();
		});
		busy = false;
	}
	function plan(event) {
		event.preventDefault();
		attempt(() => change([{ do: 'set', table: 'updates', set: { lists: day === 'off' ? 'off' : `${day} ${time}` } }]));
	}
	function said(outcome) {
		if (outcome.result === 'unchanged') return 'nothing new';
		if (outcome.result === 'new') return `new copy with ${number(outcome.names)} names`;
		if (outcome.result === 'failed') return `failed, the old copy stays in use: ${clean(outcome.error)}`;
		return `more than half would change: ${number(outcome.added)} new and ${number(outcome.removed)} removed of ${number(outcome.names)} names`;
	}
</script>

{#snippet about(list)}
	{#each [copy(list.name)] as now, at (at)}
		{#if now}{number(now.names)} names<small>{moment(now.loaded * 1000)}{now.ignored ? `, ${number(now.ignored)} lines not understood` : ''}</small>
		{:else}not loaded{/if}
	{/each}
{/snippet}

{#if may('administrator') && app.config}
	<Entries table="list" extra={about} extraTitle="Copy in use" />
{:else if status}
	<section>
		<h2>Lists</h2>
		<ul class="plain">{#each status.lists as list (list.name)}<li><strong>{clean(list.name)}</strong> {@render about(list)}</li>{:else}<li class="empty">No lists yet.</li>{/each}</ul>
	</section>
{/if}

<section class="card">
	<header class="bar">
		<h2>Updates</h2>
		{#if may('operator')}<button disabled={busy} onclick={() => update(false)}>{busy ? 'Loading …' : 'Update now'}</button>{/if}
	</header>
	{#if status?.updates.last}<p>Last attempt: {moment(status.updates.last * 1000)}{status.updates.failures ? `, ${status.updates.failures} failed in a row` : ''}</p>{/if}
	{#if results}
		<ul class="plain">{#each results.lists as [name, outcome] (name)}<li><strong>{clean(name)}</strong>: {said(outcome)}</li>{:else}<li>There is no list to load.</li>{/each}</ul>
		{#if waiting}<button class="main" disabled={busy} onclick={() => update(true)}>Accept the large change</button>{/if}
	{/if}
	{#if may('administrator') && app.config}
		<form class="bar" onsubmit={plan}>
			<label>When <select bind:value={day}>{#each DAYS as name (name)}<option>{name}</option>{/each}<option value="off">never</option></select></label>
			{#if day !== 'off'}<label>Time <input type="time" required bind:value={time} /></label>{/if}
			<button disabled={(day === 'off' ? 'off' : `${day} ${time}`) === planned}>Save</button>
		</form>
	{/if}
</section>
