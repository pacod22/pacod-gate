<script>
	import { attempt, lines, post, tell } from '../lib/state.svelte.js';
	import { clean, moment } from '../lib/text.js';

	const PART = 50;
	let state = $state(null);
	let entries = $state.raw([]);
	let more = $state(true);
	const load = (before) => attempt(async () => {
		const found = [];
		await lines('/v1/audit', { parameters: { limit: PART, before } }, (part) => found.push(...part));
		state = found.shift();
		more = found.length > 0 && found[0].entry.number > 1;
		entries = [...(before ? entries : []), ...found.reverse()];
	});
	load();
	const accept = () => attempt(async () => {
		await post('/v1/audit/accept');
		tell('Noted. The problems do not count any more.');
		await load();
	});
	const who = (by) => ({ user: clean(by.name), app: `app password ${clean(by.name)}`, local: `command line (user ${by.uid})`, schedule: 'schedule', gateway: 'the gateway itself' })[by.kind] ?? clean(by.kind);
	const kind = (line) => (line.startsWith('+') ? 'added' : line.startsWith('-') ? 'removed' : undefined);
</script>

{#if state?.problems.length}
	<section class="card attention">
		<h2>This history is not complete</h2>
		<ul>{#each state.problems as problem, at (at)}<li>{clean(problem)}</li>{/each}</ul>
		<button onclick={accept}>I have seen this</button>
	</section>
{/if}
{#if state?.hash}
	<p><small>Note number and hash elsewhere to prove later that nothing was changed: <span class="mono">{state.number}:{state.hash}</span></small></p>
{/if}
<ol class="history">
	{#each entries as { hash, entry } (hash)}
		<li class="card">
			<header><small>{moment(entry.time)}</small> <strong>{who(entry.by)}</strong> <span class="tag">{clean(entry.action)}</span> <small>no. {entry.number}</small></header>
			<p>{clean(entry.about)}</p>
			{#if entry.difference}
				<details><summary>Difference</summary><pre>{#each entry.difference.split('\n') as line, at (at)}<span class={kind(line)}>{clean(line)}{'\n'}</span>{/each}</pre></details>
			{/if}
		</li>
	{:else}{#if state}<li class="empty">Nothing has happened yet.</li>{/if}{/each}
</ol>
{#if more && entries.length}<button onclick={() => load(entries.at(-1).entry.number)}>Earlier ones</button>{/if}
