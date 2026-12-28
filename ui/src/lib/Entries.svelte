<script>
	import Dialog from './Dialog.svelte';
	import { SHARED, detach, kinds } from './kinds.js';
	import { app, change, entries, follows, groupNames, may, tell } from './state.svelte.js';
	import { clean } from './text.js';

	/** `table` is a kind of entry; `extra` shows more about one of them. */
	let { table, extra, extraTitle } = $props();
	const kind = $derived(kinds[table]);
	const shown = $derived(kind.fields.filter((field) => !field.rare));
	const all = $derived(entries(table));
	const free = $derived(may('administrator') && !(follows() && SHARED.includes(table)));
	let search = $state('');
	const found = $derived(all.map((entry, at) => ({ entry, at })).filter(({ entry }) => JSON.stringify(entry).toLowerCase().includes(search.toLowerCase())));

	let form = $state(null);
	let gone = $state(null);
	let problem = $state('');
	let busy = $state(false);

	const words = (value) => value.split(/\s+/).filter(Boolean);
	function open(at) {
		const entry = at === undefined ? {} : all[at];
		const values = {};
		for (const { key, type, options } of kind.fields) {
			const value = entry[key];
			values[key] = type === 'words' ? (value ?? []).join('\n') : type === 'yes' ? !!value
				: type === 'groups' || type === 'lists' ? [...(value ?? [])] : (value ?? options?.[0] ?? '');
		}
		problem = '';
		form = { at, values };
	}
	async function run(work) {
		busy = true;
		problem = '';
		try {
			await work();
			form = gone = null;
		} catch (error) {
			problem = error.message;
			// The numbers of the entries may be others by now.
			if (error.status === 409) {
				form = gone = null;
				tell(`Nothing was saved: ${problem}. This page shows the present state now.`, { wrong: true });
			}
		} finally {
			busy = false;
		}
	}
	function save(event) {
		event.preventDefault();
		const old = form.at === undefined ? {} : all[form.at];
		const set = {};
		for (const { key, type } of kind.fields) {
			let value = form.values[key];
			if (type === 'words') value = words(value);
			if (type === 'number' && value !== '' && value !== null) value = Number(value);
			const none = value === '' || value === null || value === false || (Array.isArray(value) && !value.length);
			if (none) {
				if (key in old) set[key] = null;
			} else if (JSON.stringify(value) !== JSON.stringify(old[key])) set[key] = value;
		}
		run(async () => {
			if (form.at === undefined) await change([{ do: 'add', table, entry: set }]);
			else if (Object.keys(set).length) await change([{ do: 'change', table, at: form.at, set }]);
		});
	}
	function ask(at) {
		problem = '';
		const name = kind.key && all[at][kind.key];
		try {
			const { changes, used } = detach(table, name, app.config.settings);
			gone = { at, changes, used, name: name || (all[at].name ?? all[at].match ?? all[at].host) };
		} catch (error) {
			gone = { at, name, stop: error.message };
		}
	}
	const remove = () => run(() => change([...gone.changes, { do: 'remove', table, at: gone.at }]));
	const show = (value) => (Array.isArray(value) ? value.map(clean).join(', ') : value === true ? 'yes' : clean(value));
	const choices = (field) => (field.type === 'groups' ? groupNames() : entries('list').map((list) => list.name));
	function toggle(key, name) {
		const now = form.values[key];
		form.values[key] = now.includes(name) ? now.filter((other) => other !== name) : [...now, name];
	}
</script>

<section>
	<header class="bar">
		<h2>{kind.title}</h2>
		{#if all.length > 8}<input type="search" placeholder="Find" aria-label="Find in {kind.title}" bind:value={search} />{/if}
		{#if free}<button class="main" onclick={() => open()}>Add {kind.one}</button>{/if}
	</header>
	{#if follows() && SHARED.includes(table)}<p><small>This comes from the leader, <span class="mono">{clean(app.config.settings.follow.url)}</span>. Change it there.</small></p>{/if}
	{#if !all.length}
		<p class="empty">{kind.empty}</p>
	{:else}
		<div class="scroll">
			<table>
				<thead><tr>
					{#each shown as field (field.key)}<th>{field.short ?? (field.type === 'yes' || field.key === 'alert' ? field.key : field.label)}</th>{/each}
					{#if extra}<th>{extraTitle}</th>{/if}<th></th>
				</tr></thead>
				<tbody>
					{#each found as { entry, at } (at)}
						<tr>
							{#each shown as field (field.key)}
								<td class={{ mono: field.wide || field.key === 'match' }}>
									{#if field.key === 'action'}<span class="tag {entry.action === 'block' ? 'blocked' : 'allowed'}">{show(entry.action)}</span>
									{:else}{show(entry[field.key])}{/if}
								</td>
							{/each}
							{#if extra}<td>{@render extra(entry)}</td>{/if}
							<td class="actions">
								{#if free}<button onclick={() => open(at)}>Edit</button>
								<button onclick={() => ask(at)}>Remove</button>{/if}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
		{#if !found.length}<p class="empty">Nothing contains this text.</p>{/if}
	{/if}
</section>

{#if form}
	<Dialog title={form.at === undefined ? `Add ${kind.one}` : `Edit ${kind.one}`} onclose={() => (form = null)}>
		<form onsubmit={save}>
			{#each kind.fields as field (field.key)}
				{#if field.type === 'yes'}
					<label class="check"><input type="checkbox" bind:checked={form.values[field.key]} /> {field.label}</label>
					{#if field.help}<small>{field.help}</small>{/if}
				{:else if field.type === 'groups' || field.type === 'lists'}
					<fieldset>
						<legend>{field.label}</legend>
						{#each choices(field) as name (name)}
							<label class="check"><input type="checkbox" checked={form.values[field.key].includes(name)} onchange={() => toggle(field.key, name)} /> {clean(name)}</label>
						{:else}<small>There are none yet.</small>{/each}
						{#if field.help}<small>{field.help}</small>{/if}
					</fieldset>
				{:else}
					<label>{field.label}
						{#if field.type === 'choice'}
							<select bind:value={form.values[field.key]}>
								{#each field.options as option (option)}<option value={option}>{option || 'as usual'}</option>{/each}
							</select>
						{:else if field.type === 'words'}
							<textarea rows="3" spellcheck="false" required={field.needed} placeholder={field.placeholder} bind:value={form.values[field.key]}></textarea>
						{:else}
							<input type={field.type ?? 'text'} min="0" required={field.needed} placeholder={field.placeholder} autocomplete="off" spellcheck="false"
								disabled={field.fixed && form.at !== undefined} bind:value={form.values[field.key]} />
						{/if}
						{#if field.help}<small>{field.help}</small>{/if}
					</label>
				{/if}
			{/each}
			{#if problem}<p class="problem" role="alert">{problem}</p>{/if}
			<footer><button type="button" onclick={() => (form = null)}>Cancel</button><button class="main" disabled={busy}>{busy ? 'Saving …' : 'Save'}</button></footer>
		</form>
	</Dialog>
{/if}

{#if gone}
	<Dialog title="Remove {kind.one}" onclose={() => (gone = null)}>
		<p class="mono">{clean(gone.name)}</p>
		{#if gone.stop}<p class="problem" role="alert">{clean(gone.stop)}</p>{/if}
		{#if gone.used?.length}<p>It is also taken out of: {gone.used.map(clean).join(', ')}.</p>{/if}
		{#if problem}<p class="problem" role="alert">{problem}</p>{/if}
		<footer><button onclick={() => (gone = null)}>Cancel</button>{#if !gone.stop}<button class="danger" disabled={busy} onclick={remove}>Remove</button>{/if}</footer>
	</Dialog>
{/if}
