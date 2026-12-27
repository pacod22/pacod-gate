<script>
	import Backup from '../lib/Backup.svelte';
	import { app, apply, attempt, loadConfig, post, rollback } from '../lib/state.svelte.js';
	import { clean, number } from '../lib/text.js';

	let text = $state(app.config.text);
	let base = $state(app.config.base);
	let result = $state('');
	let problem = $state('');
	let busy = $state(false);
	const changed = $derived(text !== app.config.text);
	const outdated = $derived(base !== app.config.base);

	function fresh() {
		({ text, base } = app.config);
		result = problem = '';
	}
	// Without own changes, the text follows the active configuration.
	let shown = app.config.text;
	$effect(() => {
		if (text === shown) fresh();
		shown = app.config.text;
	});
	async function run(work) {
		busy = true;
		result = problem = '';
		try {
			await work();
		} catch (error) {
			problem = error.message;
		} finally {
			busy = false;
		}
	}
	const check = () => run(async () => {
		const { names, warnings } = await post('/v1/config/check', { body: text });
		result = [`Correct, ${number(names)} names.`, ...warnings.map(({ place, what }) => clean(place ? `${place}: ${what}` : what))].join('\n');
	});
	const save = () => run(async () => {
		await apply(text, base);
		fresh();
	});
</script>

<p>Everything that has no page of its own is set here, for example servers, encrypted DNS, protection, the log and receivers of alerts.</p>
<textarea class="mono editor" rows="28" spellcheck="false" autocapitalize="none" aria-label="Text of the configuration" bind:value={text}></textarea>
{#if outdated}<p class="problem" role="alert">Somebody has changed the configuration in the meantime. Copy your changes, then load it again.</p>{/if}
{#if problem}<p class="problem" role="alert">{problem}</p>{/if}
{#if result}<p class="result" role="status">{result}</p>{/if}
<div class="bar">
	<button class="main" disabled={busy || !changed || outdated} onclick={save}>{busy ? 'Working …' : 'Apply'}</button>
	<button disabled={busy} onclick={check}>Check</button>
	<button disabled={busy || (!changed && !outdated)} onclick={() => attempt(loadConfig).then(fresh)}>Load again</button>
	<button disabled={busy || changed} onclick={() => run(() => rollback())}>Back to the version before</button>
</div>

<Backup />
