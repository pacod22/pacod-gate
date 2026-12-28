<script>
	import Entries from '../lib/Entries.svelte';
	import { assign, attempt, entries, follows, get, groupNames, link } from '../lib/state.svelte.js';
	import { clean, moment, number } from '../lib/text.js';

	let devices = $state(null);
	let days = $state(null);
	attempt(async () => {
		const [overview, top] = await Promise.all([get('/v1/devices'), get('/v1/statistics', { parameters: { count: 200 } })]);
		days = overview.days;
		const known = new Set(overview.devices.flatMap((device) => device.addresses.map(({ address }) => address)));
		// Those that the overview does not contain, because it is new or not wanted.
		const others = top.clients.filter(([client]) => !known.has(client));
		devices = [...overview.devices, ...others.map(([address]) => ({ names: [], addresses: [{ address }] }))];
	});
	const own = (client) => entries('group').find((group) => group.clients?.includes(client))?.name ?? '';
	const move = (event, client) => {
		const select = event.target;
		attempt(() => assign(client, select.value)).then(() => (select.value = own(client)));
	};
</script>

<Entries table="group" />

<section>
	<h2>Devices</h2>
	<p>{days ? `Devices that have asked in the last ${number(days)} days.` : 'Devices that have asked since the DNS process was started. There is no overview with their history, because of devices.days or log.level.'} A device without a group of its own belongs to the group of its network, or to the group default.</p>
	{#if devices?.length}
		<div class="scroll"><table>
			<thead><tr><th>Device</th><th>First and last query</th><th>Addresses and own groups</th></tr></thead>
			<tbody>
				{#each devices as device (device.mac ?? device.addresses[0]?.address)}
					<tr>
						<td>
							{#if device.names.length}<strong>{device.names.map(clean).join(', ')}</strong>{/if}
							{#if device.mac}<span class="mono">{clean(device.mac)}</span><small>{device.private ? 'private address, can change' : clean(device.manufacturer ?? '')}</small>
							{:else}<small>MAC address not known</small>{/if}
						</td>
						<td>{#if device.last}{moment(device.first * 1000)}<small>{moment(device.last * 1000)}</small>{:else}–{/if}</td>
						<td>
							{#each device.addresses as { address } (address)}
								<div class="address">
									<span class="mono">{clean(address)}</span>
									<select disabled={follows()} aria-label="Group of {clean(address)}" value={own(address)} onchange={(event) => move(event, address)}>
										<option value="">none</option>{#each groupNames().filter((name) => name !== 'default') as name (name)}<option value={name}>{clean(name)}</option>{/each}
									</select>
									<a class="button" href={link('log', { client: address })}>Queries</a>
								</div>
							{:else}–{/each}
						</td>
					</tr>
				{/each}
			</tbody>
		</table></div>
	{:else if devices}<p class="empty">No device has asked yet.</p>{/if}
</section>
