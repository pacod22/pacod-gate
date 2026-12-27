<script>
	import Dialog from './Dialog.svelte';
	import { app, login, provider } from './state.svelte.js';
	let password = $state('');
	let code = $state('');
	let problem = $state('');
	let { single } = $props();
	const close = () => { const { failed } = app.again; app.again = null; failed(); };
	async function enter(event) {
		event.preventDefault();
		try {
			await login(app.me.user, password, code);
			const { done } = app.again;
			app.again = null;
			done();
		} catch (error) { problem = error.message; }
	}
</script>

<Dialog title="Log in again" onclose={close}>
	<p>This change needs a login that is not older than five minutes.{#if single} Single sign-on leaves this page, so what you have entered must be entered again.{/if}</p>
	<form onsubmit={enter}>
		<label>Password <input type="password" autocomplete="current-password" required bind:value={password} /></label>
		<label>Code of the app <input inputmode="numeric" autocomplete="one-time-code" required bind:value={code} /></label>
		{#if problem}<p class="problem" role="alert">{problem}</p>{/if}
		<footer>
			<button type="button" onclick={close}>Cancel</button>
			{#if single}<button title="This leaves the page" type="button" onclick={() => provider({ fresh: true }).catch((error) => (problem = error.message))}>Single sign-on</button>{/if}
			<button class="main">Log in</button>
		</footer>
	</form>
</Dialog>
