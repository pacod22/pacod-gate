<script>
	import { attempt, call, get, post, tell } from './state.svelte.js';
	import { clean } from './text.js';

	const LONGEST = 1 << 30;
	let passphrase = $state('');
	let again = $state('');
	let opening = $state('');
	let files = $state();
	let sure = $state(false);
	let busy = $state('');

	const line = (secret) => `${JSON.stringify({ passphrase: secret })}\n`;
	async function run(what, work) {
		busy = what;
		await attempt(work);
		busy = '';
	}
	function make(event) {
		event.preventDefault();
		run('make', async () => {
			if (passphrase !== again) throw new Error('These are two different passphrases.');
			// An answer that breaks off is an error here, so half a backup is never saved.
			const content = await (await call('POST', '/v1/backup', { body: line(passphrase) })).blob();
			const address = URL.createObjectURL(content);
			const node = document.createElement('a');
			node.href = address;
			node.download = `pacod-gate-${new Date().toISOString().slice(0, 10)}.backup`;
			node.click();
			setTimeout(() => URL.revokeObjectURL(address), 60000);
			passphrase = again = '';
			tell('The backup is made. Without its passphrase, nobody can read it.');
		});
	}
	function restore(event) {
		event.preventDefault();
		run('restore', async () => {
			const [file] = files;
			if (file.size > LONGEST) throw new Error('This file is too large for a backup.');
			const { backup, applied, missing } = await post('/v1/restore', { body: new Blob([line(opening), file]) });
			// This session has ended too, and the page notices it with this call.
			await get('/v1/session').catch(() => {});
			const rest = missing.length ? ` These files are missing: ${missing.map(clean).join(', ')}` : '';
			tell(`Version ${applied.version} is active, with ${backup.users.length} users from the backup. Log in again.${rest}`);
		});
	}
</script>

<section>
	<h2>Backup</h2>
	<p>One encrypted file with configuration, lists and users. Private keys, app passwords and logs are not in it.</p>
	<form class="bar" onsubmit={make}>
		<label>New passphrase<input type="password" autocomplete="new-password" minlength="12" required bind:value={passphrase} /></label>
		<label>Again<input type="password" autocomplete="new-password" required bind:value={again} /></label>
		<button disabled={!!busy}>{busy === 'make' ? 'Working …' : 'Make a backup'}</button>
	</form>
	<h3>Restore</h3>
	<p>Replaces configuration, lists and all users, and ends every session, also yours.</p>
	<form class="bar" onsubmit={restore}>
		<label>File<input type="file" required bind:files /></label>
		<label>Passphrase of the backup<input type="password" autocomplete="off" required bind:value={opening} /></label>
		<label class="check"><input type="checkbox" required bind:checked={sure} /> Replace everything</label>
		<button disabled={!!busy || !sure}>{busy === 'restore' ? 'Working …' : 'Restore'}</button>
	</form>
</section>
