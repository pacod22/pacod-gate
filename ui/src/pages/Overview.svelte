<script>
	import { app, attempt, call, get, link, may, often, post, tell } from '../lib/state.svelte.js';
	import { clean, duration, moment, number, percent } from '../lib/text.js';

	let status = $state(null);
	let top = $state(null);
	let findings = $state(null);
	let busy = $state('');
	let minutes = $state(5);
	let group = $state('');
	let text = $state('');

	const total = $derived(Object.values(status?.dns?.queries ?? {}).reduce((sum, value) => sum + value, 0));
	const blocked = $derived(status?.dns?.queries.blocked ?? 0);

	async function load(automatic) {
		const [now, most] = await Promise.all([
			get('/v1/status', { automatic }),
			get('/v1/statistics', { automatic }).catch(() => null)
		]);
		status = now;
		top = most;
	}
	$effect(() => {
		attempt(() => load(false));
		return often(() => load(true).catch(() => {}), 10);
	});
	async function run(what, work) {
		busy = what;
		await attempt(work);
		busy = '';
	}
	const pause = (time, name) => run('pause', async () => {
		const groups = await post('/v1/pause', { parameters: { minutes: time, group: name } });
		tell(time ? `Nothing is blocked for ${time} minutes: ${groups.map(clean).join(', ') || 'no group'}.` : 'Blocking goes on.');
		await load(false);
	});
	const search = () => run('findings', async () => (findings = await get('/v1/findings')));
	const test = () => run('test', async () => {
		const results = await post('/v1/alerts/test');
		const failed = results.filter((result) => result.problem);
		if (!results.length) tell('There is no receiver yet.');
		else if (failed.length) tell(failed.map(({ name, problem }) => clean(`${name}: ${problem}`)).join('; '), { wrong: true });
		else tell('Every receiver has got the message.');
	});
	const report = () => run('report', async () => (text = await (await call('POST', '/v1/debug-report')).text()));
	const save = () => {
		const address = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
		const node = document.createElement('a');
		Object.assign(node, { href: address, download: 'pacod-gate-report.txt' }).click();
		setTimeout(() => URL.revokeObjectURL(address), 60000);
	};
	const mb = (bytes) => `${number(Math.floor(bytes / 1048576))} MB`;
	const groups = $derived((may('administrator') ? (app.config?.settings.group ?? []) : []).map((entry) => entry.name));
</script>

{#snippet most(title, rows, parameters)}
	<section class="card">
		<h2>{title}</h2>
		{#each rows as [name, count] (name)}
			<div class="share">
				<a class="mono" href={link('log', parameters(name))}>{clean(name)}</a><span>{number(count)}</span>
				<meter min="0" max={rows[0][1]} value={count} aria-hidden="true"></meter>
			</div>
		{:else}<p class="empty">Nothing yet.</p>{/each}
	</section>
{/snippet}

{#if !status}
	<p class="empty" role="status">Loading …</p>
{:else}
	{#if status.messages.length}
		<section class="card attention">
			<h2>Needs attention</h2>
			<ul>{#each status.messages as message, at (at)}<li>{clean(message)}</li>{/each}</ul>
		</section>
	{/if}
	{#if status.follow}
		{@const { url, contact, serial, applied, problem } = status.follow}
		<section class={['card', { attention: problem }]}>
			<h2>Follows <span class="mono">{clean(url)}</span></h2>
			<p>{contact ? `Last contact ${moment(contact * 1000)}.` : 'No contact yet.'}{#if serial}{' '}{applied ? 'The newest policy was used.' : 'The newest policy is not used yet.'}{/if}</p>
			{#if problem}<p class="problem">{clean(problem)}</p>{/if}
		</section>
	{/if}
	{#if status.dns}
		<dl class="tiles">
			<div><dt>Queries</dt><dd>{number(total)}</dd></div>
			<div><dt>Blocked</dt><dd>{percent(blocked, total)}</dd><small>{number(blocked)} of them</small></div>
			<div><dt>Names in the policy</dt><dd>{number(status.dns.names)}</dd></div>
			<div><dt>Running for</dt><dd>{duration(status.dns.uptime)}</dd><small>version {status.version ?? '–'} of the configuration</small></div>
		</dl>
	{:else}
		<p class="problem" role="alert">The DNS process is not running.</p>
	{/if}

	{#if status.host.memory || status.host.disk || status.host.load}
		{@const { load, cores, memory, disk, temperature } = status.host}
		<dl class="tiles">
			{#if load}<div><dt>Load of the machine</dt><dd>{(load[0] / 100).toFixed(2)}</dd><small>{cores} cores; {(load[2] / 100).toFixed(2)} over 15 minutes</small></div>{/if}
			{#if memory}<div><dt>Free memory</dt><dd>{mb(memory[1])}</dd><small>of {mb(memory[0])}</small></div>{/if}
			{#if disk}<div><dt>Free on the disk</dt><dd>{mb(disk[1])}</dd><small>of {mb(disk[0])}</small></div>{/if}
			{#if temperature != null}<div><dt>Temperature</dt><dd>{temperature} °C</dd></div>{/if}
		</dl>
	{/if}

	{#if status.dns && may('operator')}
		<section class="card bar">
			<h2>Pause blocking</h2>
			{#if status.dns.paused.length}
				<span>{status.dns.paused.map(([name, left]) => `${clean(name)}: ${duration(left)} left`).join(', ')}</span>
				<button class="main" disabled={!!busy} onclick={() => pause(0)}>Block again</button>
			{/if}
			<label>Group
				{#if groups.length}
					<select bind:value={group}><option value="">all that are not strict</option>{#each groups as name (name)}<option value={name}>{clean(name)}</option>{/each}</select>
				{:else}<input placeholder="all that are not strict" bind:value={group} />{/if}
			</label>
			<label>Minutes <input type="number" min="1" max="1440" bind:value={minutes} /></label>
			<button disabled={!!busy || !minutes} onclick={() => pause(minutes, group)}>Pause</button>
		</section>
	{/if}

	{#if top}
		<div class="columns">
			{@render most('Most frequent names', top.names, (name) => ({ name }))}
			{@render most('Most often blocked', top.blocked, (name) => ({ name, status: 'blocked' }))}
			{@render most('Most active devices', top.clients, (client) => ({ client }))}
		</div>
	{/if}

	<div class="columns">
		{#if status.dns}
			<section class="card">
				<h2>Upstream servers</h2>
				<ul class="plain">
					{#each status.dns.upstream as server (server.server)}
						<li><span class="tag {server.works ? 'allowed' : 'blocked'}">{server.works ? 'works' : 'fails'}</span> <span class="mono">{clean(server.server)}</span>
							{#if server.problem}<small>{clean(server.problem)}{server.since == null ? '' : `, ${duration(server.since)} ago`}</small>{/if}</li>
					{/each}
				</ul>
				<p><small>DNSSEC {status.dns.dnssec ? `checks signatures; ${number(status.dns.bogus)} answers refused` : 'is off'}.</small></p>
			</section>
		{/if}
		<section class="card">
			<header class="bar"><h2>Alerts</h2>{#if may('operator')}<button disabled={!!busy} onclick={test}>Send a test</button>{/if}</header>
			<ul class="plain">
				{#each status.receivers as receiver (receiver.name)}
					<li><span class="tag {receiver.problem ? 'blocked' : 'allowed'}">{receiver.problem ? 'fails' : 'works'}</span> {clean(receiver.name)}
						{#if receiver.problem}<small>{clean(receiver.problem)}</small>{/if}
						{#if receiver.waiting || receiver.lost}<small>{number(receiver.waiting)} waiting, {number(receiver.lost)} lost</small>{/if}</li>
				{:else}<li class="empty">No receiver has been used yet.</li>{/each}
			</ul>
		</section>
	</div>

	<section class="card">
		<header class="bar"><h2>Suspicious devices</h2><button disabled={!!busy} onclick={search}>{busy === 'findings' ? 'Searching …' : 'Search the log'}</button></header>
		{#if findings}
			<ul class="plain">
				{#each findings as { time, client, kind, domain }, at (at)}
					<li><small>{moment(time)}</small> <a class="mono" href={link('log', { client })}>{clean(client)}</a>
						{kind === 'tunnel' ? 'probably sends data through DNS, with names below' : 'looks for many domains that look invented, such as'} <span class="mono">{clean(domain)}</span></li>
				{:else}<li class="empty">Nothing in the log looks suspicious.</li>{/each}
			</ul>
		{/if}
	</section>
	{#if may('administrator')}
		<section class="card">
			<header class="bar"><h2>Debug report</h2><button disabled={!!busy} onclick={report}>{busy === 'report' ? 'Working …' : 'Make a report'}</button>
				{#if text}<button onclick={save}>Save as a file</button>{/if}</header>
			<p><small>For somebody who helps you. It contains no passwords, keys, names or addresses, and is never sent anywhere. Read it before you give it to somebody.</small></p>
			{#if text}<pre class="mono result">{text.split('\n').map(clean).join('\n')}</pre>{/if}
		</section>
	{/if}
	<p><small>pacod-gate {clean(status.program)}</small></p>
{/if}
