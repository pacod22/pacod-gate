<script>
	import Dialog from '../lib/Dialog.svelte';
	import { app, attempt, call, get, post, tell } from '../lib/state.svelte.js';
	import { clean } from '../lib/text.js';

	const ROLES = ['viewer', 'operator', 'administrator'];
	let users = $state([]);
	let name = $state('');
	let role = $state('viewer');
	let invited = $state(null);
	let gone = $state(null);
	const load = async () => (users = await get('/v1/users'));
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
		<p>{clean(gone)} is logged out at once and cannot log in any more.</p>
		<footer><button onclick={() => (gone = null)}>Cancel</button><button class="danger" onclick={remove}>Remove</button></footer>
	</Dialog>
{/if}
