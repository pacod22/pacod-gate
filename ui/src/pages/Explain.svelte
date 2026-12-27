<script>
	import { untrack } from 'svelte';
	import { get, link, place } from '../lib/state.svelte.js';
	import { clean, reason } from '../lib/text.js';

	const CODES = { 0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED' };
	let form = $state({ name: '', type: 'A', client: '' });
	let found = $state(null);
	let problem = $state('');
	let busy = $state(false);

	async function ask() {
		busy = true;
		problem = '';
		found = null;
		try {
			found = await get('/v1/explain', { parameters: form });
		} catch (error) {
			problem = error.message;
		} finally {
			busy = false;
		}
	}
	$effect(() => {
		const { name = '', type = 'A', client = '' } = place.query;
		untrack(() => {
			Object.assign(form, { name, type, client });
			if (name && client) ask();
		});
	});
	function submit(event) {
		event.preventDefault();
		const next = link('explain', { ...form, name: form.name.trim(), client: form.client.trim() });
		if (location.hash === next) ask();
		else location.hash = next;
	}
</script>

<form class="bar card" onsubmit={submit}>
	<label>Name <input required spellcheck="false" autocomplete="off" placeholder="www.example.org" bind:value={form.name} /></label>
	<label>Type <input required size="6" spellcheck="false" bind:value={form.type} /></label>
	<label>Device that would ask <input required spellcheck="false" autocomplete="off" placeholder="192.168.1.20" bind:value={form.client} /></label>
	<button class="main" disabled={busy}>{busy ? 'Asking …' : 'Explain'}</button>
</form>
{#if problem}<p class="problem" role="alert">{problem}</p>{/if}

{#if found}
	<section class="card">
		<h2 class="mono">{clean(found.name)} {clean(found.type)}</h2>
		<p><span class="tag {found.status}">{clean(found.status)}</span> {reason(found.reason)}</p>
		<dl class="facts">
			<dt>Device</dt><dd class="mono">{clean(found.client)}{found.mac ? ` (${clean(found.mac)})` : ''}{found.permitted ? '' : ' – may not ask, so it gets no answer'}</dd>
			<dt>Group</dt><dd>{clean(found.group)}, recognised by {clean(found.recognised_by)}{found.paused ? '; paused at the moment' : ''}</dd>
			<dt>Answer</dt><dd class="mono">{found.code == null ? 'none' : (CODES[found.code] ?? found.code)}{#each found.answer as record, at (at)}<br />{clean(record)}{/each}</dd>
			{#if found.problem}<dt>DNSSEC</dt><dd>{clean(found.problem)}</dd>{/if}
		</dl>
	</section>
	<section class="card">
		<h2>Step by step</h2>
		<ol class="steps">
			{#each found.steps as step, at (at)}
				<li>
					<span class="mono">{clean(step.name)}</span> <span class="tag {step.result}">{clean(step.result)}</span> {reason(step.reason)}
					{#if step.entry}<small>Entry of the list: <span class="mono">{clean(step.entry)}</span></small>{/if}
					{#if step.overruled}<small>This does not count, because the first name is allowed on purpose.</small>{/if}
					{#if step.also.length}<small>Applies too, but does not decide: {step.also.map(clean).join(', ')}</small>{/if}
				</li>
			{/each}
		</ol>
	</section>
{/if}
