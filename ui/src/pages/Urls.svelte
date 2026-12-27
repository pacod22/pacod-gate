<script>
	import Entries from '../lib/Entries.svelte';
	import { app, attempt, change, entries, get, may, often } from '../lib/state.svelte.js';
	import { clean, moment, number } from '../lib/text.js';

	// From this number on, refused connections are more than chance.
	const SUGGESTED = 3;
	let status = $state(null);
	let hits = $state(null);
	let busy = $state(false);
	let listen = $state('');
	let exceptions = $state('');

	const gateway = $derived(status?.gateway);
	const settings = $derived(app.config?.settings.gateway);
	const requests = $derived(Object.entries(gateway?.requests ?? {}).filter(([, count]) => count));
	const suggested = $derived((gateway?.refused ?? []).filter(({ host, connections }) => connections >= SUGGESTED && !settings?.no_inspection?.includes(host)));

	async function load(automatic) {
		status = await get('/v1/status', { automatic });
	}
	$effect(() => {
		// Again after every change of the configuration.
		listen = (settings?.listen ?? []).join('\n');
		exceptions = (settings?.no_inspection ?? []).join('\n');
		attempt(() => load(false));
		return often(() => load(true).catch(() => {}), 5);
	});
	async function run(work) {
		busy = true;
		await attempt(work);
		busy = false;
	}
	const words = (text) => text.split(/\s+/).filter(Boolean);
	const set = (values) => run(() => change([{ do: 'set', table: 'gateway', set: values }]));
	const save = (event) => {
		event.preventDefault();
		const none = words(exceptions);
		set({ listen: words(listen), no_inspection: none.length ? none : null });
	};
	const show = () => run(async () => (hits = await get('/v1/url-hits', { parameters: { limit: 200 } })));
	const download = () => {
		const address = URL.createObjectURL(new Blob([gateway.root[0]], { type: 'application/x-x509-ca-cert' }));
		Object.assign(document.createElement('a'), { href: address, download: 'pacod-gate-root.crt' }).click();
		setTimeout(() => URL.revokeObjectURL(address), 60000);
	};
</script>

<p>Rules for parts of a website, for example one folder. For this, the gateway ends the encryption of the hosts that have such a rule, and only for groups with URL inspection.
	It can then read what these devices exchange with these hosts, so tell the people who use them.</p>

{#if gateway}
	<section class={['card', { attention: gateway.problem || gateway.uncovered.length }]}>
		<h2>Gateway</h2>
		{#if gateway.problem}<p class="problem" role="alert">No device is led to the gateway, because of its certificate: {clean(gateway.problem)}</p>
		{:else}<p>It serves {number(gateway.hosts)} hosts.{#if requests.length}{' '}Requests: {requests.map(([what, count]) => `${number(count)} ${clean(what)}`).join(', ')}.{/if}</p>{/if}
		{#if gateway.uncovered.length}<p class="problem" role="alert">The certificate is not for {gateway.uncovered.map(clean).join(', ')}. Use <span class="mono">pacod-gate ca sign</span> on the machine.</p>{/if}
		{#if gateway.log}<p class="problem">The log cannot be written: {clean(gateway.log)}</p>{/if}
		{#if gateway.unasked}<p><small>For {number(gateway.unasked)} connections, nobody could say whether the certificate of the server was revoked.</small></p>{/if}
		{#if gateway.root}
			<dl class="facts">
				<dt>Valid until</dt><dd>{gateway.until ? moment(gateway.until * 1000) : '–'}</dd>
				<dt>Fingerprint</dt><dd class="mono">{clean(gateway.root[1])}</dd>
			</dl>
			<p><small>Each inspected device must trust this certificate. Compare the fingerprint on the device before you accept it.</small></p>
			<button onclick={download}>Download the certificate</button>
		{/if}
	</section>
{:else if status && settings && entries('url_rule').length}
	<p class="problem" role="alert">The URL gateway is not running, so the fallback of each rule counts for the whole host.</p>
{/if}

{#if suggested.length}
	<section class="card attention">
		<h2>Devices refuse the certificate</h2>
		<p>Either the certificate is missing on these devices, or an app accepts only that of its maker. For such an app, the gateway can leave the host alone. The fallback of each rule then counts for the whole host.</p>
		<ul class="plain">
			{#each suggested as { host, connections, devices } (host)}
				<li><span class="mono">{clean(host)}</span> <small>{number(connections)} connections of {number(devices)} devices</small>
					{#if may('administrator') && settings}<button disabled={busy} onclick={() => set({ no_inspection: [...(settings.no_inspection ?? []), host] })}>Do not inspect</button>{/if}</li>
			{/each}
		</ul>
	</section>
{/if}

{#if may('administrator') && app.config}
	<Entries table="url_rule" />
	<section class="card">
		<h2>Settings</h2>
		<form onsubmit={save}>
			<label>Addresses of the gateway
				<textarea rows="2" spellcheck="false" required placeholder="192.168.1.3:443" bind:value={listen}></textarea>
				<small>One IPv4 address, one IPv6 address or both, with port 443. This machine needs them for itself, beside those of the page and of DNS.</small></label>
			<label>Hosts that are never inspected
				<textarea rows="3" spellcheck="false" placeholder="||bank.example^" bind:value={exceptions}></textarea>
				<small>One in each line: name, or ||name^ with all names below it.</small></label>
			<footer><button class="main" disabled={busy}>Save</button></footer>
		</form>
	</section>
{/if}

<section>
	<header class="bar"><h2>What the rules have decided</h2><button disabled={busy} onclick={show}>{hits ? 'Again' : 'Show'}</button></header>
	{#if hits?.length}
		<div class="scroll"><table>
			<thead><tr><th>Time</th><th>Device</th><th>Address</th><th>Result</th><th>Rule</th></tr></thead>
			<tbody>
				{#each hits as hit, at (at)}
					<tr>
						<td class="time">{moment(hit.time * 1000)}</td>
						<td class="mono device">{hit.client ? clean(hit.client) : 'hidden'}</td>
						<td class="mono name">{clean(hit.method)} {clean(hit.host + hit.path)}</td>
						<td><span class="tag {hit.action === 'block' ? 'blocked' : 'allowed'}">{clean(hit.action)}</span></td>
						<td class="mono">{clean(hit.rule)}</td>
					</tr>
				{/each}
			</tbody>
		</table></div>
	{:else if hits}<p class="empty">No rule has decided yet, or the log is off.</p>{/if}
</section>
