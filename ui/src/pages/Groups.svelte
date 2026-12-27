<script>
	import Entries from '../lib/Entries.svelte';
	import { assign, attempt, entries, get, groupNames, link } from '../lib/state.svelte.js';
	import { clean, number } from '../lib/text.js';

	let clients = $state(null);
	attempt(async () => (clients = (await get('/v1/statistics', { parameters: { count: 200 } })).clients));
	const own = (client) => entries('group').find((group) => group.clients?.includes(client))?.name ?? '';
	const move = (event, client) => {
		const select = event.target;
		attempt(() => assign(client, select.value)).then(() => (select.value = own(client)));
	};
</script>

<Entries table="group" />

<section>
	<h2>Devices</h2>
	<p>Devices that have asked since the DNS process was started. A device without a group of its own belongs to the group of its network, or to the group default.</p>
	{#if clients?.length}
		<div class="scroll"><table>
			<thead><tr><th>Device</th><th>Queries</th><th>Own group</th><th></th></tr></thead>
			<tbody>
				{#each clients as [client, count] (client)}
					<tr>
						<td class="mono">{clean(client)}</td><td class="number">{number(count)}</td>
						<td><select aria-label="Group of {clean(client)}" value={own(client)} onchange={(event) => move(event, client)}>
							<option value="">none</option>{#each groupNames().filter((name) => name !== 'default') as name (name)}<option value={name}>{clean(name)}</option>{/each}
						</select></td>
						<td class="actions"><a class="button" href={link('log', { client })}>Queries</a></td>
					</tr>
				{/each}
			</tbody>
		</table></div>
	{:else if clients}<p class="empty">No device has asked yet.</p>{/if}
</section>
