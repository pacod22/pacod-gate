<script>
	import Again from './lib/Again.svelte';
	import { app, attempt, get, link, loadConfig, logout, look, may, place, rollback } from './lib/state.svelte.js';
	import { clean } from './lib/text.js';
	import Addresses from './pages/Addresses.svelte';
	import Config from './pages/Config.svelte';
	import Entrance from './pages/Entrance.svelte';
	import Explain from './pages/Explain.svelte';
	import Groups from './pages/Groups.svelte';
	import History from './pages/History.svelte';
	import Lists from './pages/Lists.svelte';
	import Local from './pages/Local.svelte';
	import Log from './pages/Log.svelte';
	import Overview from './pages/Overview.svelte';
	import Rules from './pages/Rules.svelte';
	import Urls from './pages/Urls.svelte';
	import Users from './pages/Users.svelte';

	const pages = [
		{ at: '', title: 'Overview', page: Overview },
		{ at: 'log', title: 'Query log', page: Log },
		{ at: 'explain', title: 'Explain', page: Explain },
		{ at: 'lists', title: 'Lists', page: Lists },
		{ at: 'groups', title: 'Groups and devices', page: Groups, admin: true },
		{ at: 'rules', title: 'Rules', page: Rules, admin: true },
		{ at: 'urls', title: 'Web addresses', page: Urls },
		{ at: 'local', title: 'Local names', page: Local, admin: true },
		{ at: 'addresses', title: 'Addresses', page: Addresses },
		{ at: 'config', title: 'Configuration', page: Config, admin: true },
		{ at: 'users', title: 'Users', page: Users, admin: true },
		{ at: 'history', title: 'History', page: History, admin: true }
	];
	const open = $derived(pages.filter((page) => !page.admin || may('administrator')));
	const now = $derived(open.find((page) => page.at === place.page) ?? open[0]);
	const Page = $derived(now.page);
	let single = $state(false);

	look();
	get('/v1/login').then((ways) => (single = ways.provider), () => {});
	get('/v1/session').then((me) => (app.me = me), () => (app.me = null));

	$effect(() => {
		document.title = `${app.me ? now.title : 'Login'} – pacod-gate`;
	});
	// Whoever may change something needs the configuration on almost every page.
	$effect(() => {
		if (may('administrator')) attempt(loadConfig);
	});
</script>

<svelte:window onhashchange={look} />

{#if app.me === undefined}
	<p class="empty" role="status">Loading …</p>
{:else if app.me === null}
	<Entrance {single} />
{:else}
	<a class="skip" href="#main" onclick={(event) => { event.preventDefault(); document.getElementById('main').focus(); }}>Skip to the content</a>
	<div class="frame">
		<nav aria-label="Pages">
			<strong class="brand"><img src="/icon.svg" alt="" width="24" height="24" /> pacod-gate</strong>
			<ul>
				{#each open as page (page.at)}
					<li><a href={link(page.at)} aria-current={page === now ? 'page' : undefined}>{page.title}</a></li>
				{/each}
			</ul>
			<div class="me">
				<span>{clean(app.me.user)}<small>{app.me.role}</small></span>
				<button onclick={() => attempt(logout)}>Log out</button>
			</div>
		</nav>
		<main id="main" tabindex="-1">
			<h1>{now.title}</h1>
			{#if now.admin && !app.config}<p class="empty" role="status">Loading …</p>{:else}<Page />{/if}
		</main>
	</div>
{/if}

{#if app.again}<Again {single} />{/if}

<div class="notices" aria-live="polite">
	{#if app.notice}
		<div class={['notice', { wrong: app.notice.wrong }]}>
			<span>{app.notice.text}</span>
			{#if app.notice.undo}<button onclick={() => attempt(() => rollback(app.notice.undo))}>Undo</button>{/if}
			<button aria-label="Close" onclick={() => (app.notice = null)}>×</button>
		</div>
	{/if}
</div>
