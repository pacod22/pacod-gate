<script>
	import Entries from '../lib/Entries.svelte';
	import { app, attempt, change, entries, get, may, often, post, tell } from '../lib/state.svelte.js';
	import { clean, moment, number } from '../lib/text.js';

	let status = $state(null);
	let found = $state(null);
	let search = $state('');
	let busy = $state(false);
	let files = $state(null);

	async function load(automatic) {
		status = await get('/v1/status', { automatic });
		// Without the DHCP process, there is nothing to show.
		found = status.dhcp ? await get('/v1/dhcp/leases', { automatic }) : null;
	}
	$effect(() => {
		// Again after every change of the configuration.
		void app.config;
		attempt(() => load(false));
		return often(() => load(true).catch(() => {}), 5);
	});
	async function run(work) {
		busy = true;
		await attempt(work);
		busy = false;
	}
	const shown = $derived((found?.leases ?? []).filter((lease) => JSON.stringify(lease).toLowerCase().includes(search.toLowerCase())));
	const at = (name) => entries('dhcp').findIndex((range) => range.interface === name);
	const set = (name, fixed) => change([{ do: 'change', table: 'dhcp', at: at(name), set: { fixed } }]);
	const fix = ({ interface: name, address, mac, name: device }) => run(async () => {
		const old = entries('dhcp')[at(name)].fixed ?? [];
		// A name can belong to only one device.
		const free = device && !old.some((entry) => entry.name?.toLowerCase() === device);
		await set(name, [...old, { mac, address, ...(free && { name: device }) }]);
	});
	const loosen = ({ interface: name, address }) => run(() => set(name, entries('dhcp')[at(name)].fixed.filter((entry) => entry.address !== address)));
	const take = (event) => {
		event.preventDefault();
		run(async () => {
			const { current, over, left } = await post('/v1/dhcp/leases', { body: files[0] });
			const rest = left.length ? ` Not taken over: ${left.map(clean).join('; ')}.` : '';
			tell(`${number(current)} current leases are taken over, and ${number(over)} that are over.${rest}`, { wrong: !!left.length });
			files = null;
			event.target.reset();
		});
	};
</script>

{#each status?.dhcp?.ranges ?? [] as range (range.interface)}
	<section class={['card', { attention: range.problem || range.others.length }]}>
		<h2 class="mono">{clean(range.interface)}</h2>
		{#if range.problem}<p class="problem" role="alert">No device gets an address: {clean(range.problem)}.</p>
		{:else if range.waits && range.others.length}
			<p class="problem" role="alert">No device gets an address, because another DHCP server answers: {range.others.map(clean).join(', ')}. Switch it off, and this one begins by itself.</p>
		{:else if range.waits}<p role="status">Looks for other DHCP servers first. This takes about ten seconds.</p>
		{:else}
			<p>{number(range.leased)} of {number(range.size)} addresses are in use.</p>
			{#if range.others.length}<p class="problem" role="alert">Another DHCP server answers too: {range.others.map(clean).join(', ')}. Both can give the same address to different devices.</p>{/if}
			{#if range.limited}<p class="problem">Many new devices came at once, so only some of them get an address.</p>{/if}
		{/if}
		{#if range.ipv6?.problem}<p class="problem">IPv6: {clean(range.ipv6.problem)}</p>
		{:else if range.ipv6 && !range.waits}<p><small>IPv6: DNS server {range.ipv6.dns.join(', ') || 'none'}; networks {range.ipv6.prefixes.map((prefix) => `${prefix}/64`).join(', ') || 'none'}</small></p>{/if}
	</section>
{/each}
{#if status?.dhcp?.problem}<p class="problem" role="alert">No device gets an address, because the leases cannot be written: {clean(status.dhcp.problem)}</p>{/if}
{#if status && !status.dhcp && entries('dhcp').length}
	<p class="problem" role="alert">The DHCP process is not running, so devices get no addresses.</p>
{/if}

{#if may('administrator') && app.config}<Entries table="dhcp" />
{:else if status && !status.dhcp}<p class="empty">The DHCP server is not running.</p>{/if}

{#if found}
	<section>
		<header class="bar">
			<h2>Devices</h2>
			{#if found.leases.length > 8}<input type="search" placeholder="Find" aria-label="Find in Devices" bind:value={search} />{/if}
		</header>
		{#if found.leases.length}
			<div class="scroll"><table>
				<thead><tr><th>Address</th><th>Device</th><th>Until</th><th></th></tr></thead>
				<tbody>
					{#each shown as lease (lease.address)}
						<tr>
							<td class="mono">{lease.address}{#if lease.fixed} <span class="tag">fixed</span>{/if}</td>
							<td>{#if lease.name}<strong>{clean(lease.name)}</strong>{/if}<small class="mono">{clean(lease.mac ?? '')}</small></td>
							<td>{lease.until ? moment(lease.until * 1000) : 'not there now'}</td>
							<td class="actions">
								{#if may('administrator') && at(lease.interface) >= 0}
									{#if lease.fixed}<button disabled={busy} onclick={() => loosen(lease)}>Not fixed any more</button>
									{:else if lease.mac}<button disabled={busy} onclick={() => fix(lease)}>Always this address</button>{/if}
								{/if}
							</td>
						</tr>
					{/each}
				</tbody>
			</table></div>
			{#if !shown.length}<p class="empty">Nothing contains this text.</p>{/if}
			{#if found.total > found.leases.length}<p><small>Only {number(found.leases.length)} of {number(found.total)} are shown.</small></p>{/if}
		{:else}<p class="empty">No device has an address from here yet.</p>{/if}
	</section>
{/if}

{#if may('administrator')}
	<section class="card">
		<h2>Leases of Pi-hole</h2>
		<p>Devices keep their addresses if you take over the file <span class="mono">dhcp.leases</span> of its export before you switch its DHCP server off.</p>
		<form class="bar" onsubmit={take}>
			<label>File <input type="file" required bind:files /></label>
			<button disabled={busy || !files?.length}>Take over</button>
		</form>
	</section>
{/if}
