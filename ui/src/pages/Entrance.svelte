<script>
	import { app, link, login, place, post, provider } from '../lib/state.svelte.js';
	import { clean } from '../lib/text.js';

	let { single } = $props();
	let user = $state('');
	let password = $state('');
	let repeated = $state('');
	let code = $state('');
	let invitation = $state('');
	let invited = $state(null);
	let problem = $state('');
	let busy = $state(false);
	const setup = $derived(place.page === 'setup');

	async function run(event, work) {
		event?.preventDefault();
		busy = true;
		problem = '';
		try {
			await work();
		} catch (error) {
			problem = error.message + (error.wait ? ` (${error.wait} s)` : '');
		} finally {
			busy = false;
		}
	}
	const enter = (event) => run(event, () => login(user, password, code));
	const look = (event) => run(event, async () => {
		invited = await post('/v1/setup', { body: JSON.stringify({ code: invitation.trim() }) });
	});
	const finish = (event) => run(event, async () => {
		if (password !== repeated) throw new Error('The two passwords are different.');
		app.me = await post('/v1/setup', { body: JSON.stringify({ code: invitation.trim(), password, totp: code }) });
		location.hash = '#/';
	});
	const app_link = $derived(invited && `otpauth://totp/pacod-gate:${encodeURIComponent(invited.user)}?secret=${invited.secret}&issuer=pacod-gate`);
</script>

<main class="entrance">
	<h1><img src="/icon.svg" alt="" width="32" height="32" /> pacod-gate</h1>
	{#if !setup}
		<form onsubmit={enter}>
			<label>User <input autocomplete="username" autocapitalize="none" spellcheck="false" required bind:value={user} /></label>
			<label>Password <input type="password" autocomplete="current-password" required bind:value={password} /></label>
			<label>Code of the app <input inputmode="numeric" autocomplete="one-time-code" required bind:value={code} /></label>
			{#if problem}<p class="problem" role="alert">{problem}</p>{/if}
			<button class="main" disabled={busy}>{busy ? 'Checking …' : 'Log in'}</button>
		</form>
		{#if single}<button disabled={busy} onclick={() => run(null, () => provider({}))}>Single sign-on</button>{/if}
		<a href={link('setup')}>I have a code from the administrator</a>
	{:else if !invited}
		<form onsubmit={look}>
			<label>Code from the administrator <input class="mono" autocomplete="off" spellcheck="false" required bind:value={invitation} />
				<small>It counts once, for 15 minutes.</small></label>
			{#if problem}<p class="problem" role="alert">{problem}</p>{/if}
			<button class="main" disabled={busy}>Choose a password</button>
			{#if single}<button type="button" disabled={busy || !invitation} onclick={() => run(null, () => provider({ code: invitation.trim() }))}>Use single sign-on</button>{/if}
		</form>
		<a href={link('')}>Back to the login</a>
	{:else}
		<p>Welcome, <strong>{clean(invited.user)}</strong> ({invited.role}).</p>
		<form onsubmit={finish}>
			<input type="hidden" autocomplete="username" value={invited.user} />
			<label>New password <input type="password" autocomplete="new-password" required bind:value={password} /></label>
			<label>Again <input type="password" autocomplete="new-password" required bind:value={repeated} /></label>
			<div class="card">
				<p>Enter this key in an app for one-time codes, or <a href={app_link}>open the app on this device</a>.</p>
				<p class="mono secret">{invited.secret.match(/.{1,4}/g).join(' ')}</p>
			</div>
			<label>Code that the app shows <input inputmode="numeric" autocomplete="one-time-code" required bind:value={code} /></label>
			{#if problem}<p class="problem" role="alert">{problem}</p>{/if}
			<button class="main" disabled={busy}>{busy ? 'Saving …' : 'Save and log in'}</button>
		</form>
	{/if}
</main>
