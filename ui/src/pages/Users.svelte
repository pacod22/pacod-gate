<script>
	import Dialog from '../lib/Dialog.svelte';
	import { app, attempt, call, get, newest, post, tell } from '../lib/state.svelte.js';
	import { clean, moment } from '../lib/text.js';

	const ROLES = ['viewer', 'operator', 'administrator'];
	let users = $state([]);
	let name = $state('');
	let role = $state('viewer');
	let invited = $state(null);
	let gone = $state(null);
	let apps = $state([]);
	let app_name = $state('');
	let app_role = $state('viewer');
	let days = $state(90);
	let made = $state(null);
	let ended = $state(null);
	const load = newest(() => Promise.all([get('/v1/users'), get('/v1/apps')]), (both) => ([users, apps] = both));
	attempt(load);

	const invite = (user, as) => attempt(async () => {
		const answer = await post('/v1/users/code', { parameters: { name: user, role: as } });
		invited = { ...answer, name: user };
		name = '';
		await load();
	});
	const remove = () => attempt(async () => {
		const user = gone;
		gone = null;
		await call('DELETE', '/v1/users', { parameters: { name: user } });
		tell(`${clean(user)} cannot log in any more.`);
		await load();
	});

	const make = () => attempt(async () => {
		const parameters = { name: app_name, role: app_role, days };
		made = { ...await post('/v1/apps', { parameters }), name: app_name };
		app_name = '';
		await load();
	});
	const end = () => attempt(async () => {
		const name = ended;
		ended = null;
		await call('DELETE', '/v1/apps', { parameters: { name } });
		tell(`The app password ${clean(name)} counts no more.`);
		await load();
	});
</script>

<div class="scroll"><table>
	<thead><tr><th>Name</th><th>Role</th><th>Login</th><th></th></tr></thead>
	<tbody>
		{#each users as user (user.name)}
			<tr>
				<td>{clean(user.name)}</td><td>{user.role}</td>
				<td>{user.ready ? 'password and app' : user.linked ? '' : 'not set up yet'}{user.ready && user.linked ? ', ' : ''}{user.linked ? 'single sign-on' : ''}</td>
				<td class="actions"><button onclick={() => invite(user.name)}>New code</button>
					{#if user.name !== app.me.user}<button onclick={() => (gone = user.name)}>Remove</button>{/if}</td>
			</tr>
		{/each}
	</tbody>
</table></div>

<form class="bar card" onsubmit={(event) => { event.preventDefault(); invite(name, role); }}>
	<label>New user <input required autocomplete="off" autocapitalize="none" spellcheck="false" bind:value={name} /></label>
	<label>Role <select bind:value={role}>{#each ROLES as one (one)}<option>{one}</option>{/each}</select></label>
	<button class="main">Create a code</button>
</form>
<p><small>A viewer sees the state and the log. An operator can also pause blocking and update lists. An administrator can do everything.</small></p>

<h2>App passwords</h2>
<p><small>For programs that use the API. They send it as <span class="mono">Authorization: Bearer …</span>. It never manages users, and may never do more than the user who has made it. The role instance is for another pacod-gate that follows this one: it gets the policy, and nothing else.</small></p>
<div class="scroll"><table>
	<thead><tr><th>Name</th><th>Role</th><th>Made by</th><th>Until</th><th></th></tr></thead>
	<tbody>
		{#each apps as one (one.name)}
			<tr>
				<td>{clean(one.name)}</td>
				<td>{one.role}{one.now === null ? ', counts no more' : one.now !== one.role ? `, now only ${one.now}` : ''}</td>
				<td>{one.owner ? clean(one.owner) : 'command line'}</td><td>{moment(one.until * 1000)}</td>
				<td class="actions"><button onclick={() => (ended = one.name)}>End</button></td>
			</tr>
		{:else}<tr><td colspan="5">There is none.</td></tr>{/each}
	</tbody>
</table></div>
<form class="bar card" onsubmit={(event) => { event.preventDefault(); make(); }}>
	<label>Program <input required autocomplete="off" autocapitalize="none" spellcheck="false" bind:value={app_name} /></label>
	<label>Its role <select bind:value={app_role}>{#each [...ROLES, 'instance'] as one (one)}<option>{one}</option>{/each}</select></label>
	<label>Days <input required type="number" min="1" max="366" bind:value={days} /></label>
	<button class="main">Create an app password</button>
</form>

{#if made}
	<Dialog title="App password {clean(made.name)}" onclose={() => (made = null)}>
		<p class="mono secret">{made.password}</p>
		<p>It is shown only now, and counts until {moment(made.until * 1000)}.</p>
		<footer><button class="main" onclick={() => (made = null)}>Close</button></footer>
	</Dialog>
{/if}
{#if ended}
	<Dialog title="End app password" onclose={() => (ended = null)}>
		<p>The program with the app password {clean(ended)} is refused from now on.</p>
		<footer><button onclick={() => (ended = null)}>Cancel</button><button class="danger" onclick={end}>End it</button></footer>
	</Dialog>
{/if}
{#if invited}
	<Dialog title="Code for {clean(invited.name)}" onclose={() => (invited = null)}>
		<p class="mono secret">{invited.code}</p>
		<p>It counts once, for 15 minutes. It is entered under “I have a code” at:</p>
		<ul>{#each invited.addresses as address (address)}<li class="mono">{clean(address)}</li>{/each}</ul>
		<p>If the browser warns, the certificate must have this fingerprint (SHA-256):</p>
		<p class="mono">{invited.fingerprint}</p>
		<footer><button class="main" onclick={() => (invited = null)}>Close</button></footer>
	</Dialog>
{/if}
{#if gone}
	<Dialog title="Remove user" onclose={() => (gone = null)}>
		<p>{clean(gone)} is logged out at once and cannot log in any more. App passwords that this user has made end too.</p>
		<footer><button onclick={() => (gone = null)}>Cancel</button><button class="danger" onclick={remove}>Remove</button></footer>
	</Dialog>
{/if}
