// Everything that more than one page needs: the session, calls of the API, and the configuration.
import { clean, reason } from './text.js';

const ENTRANCE = ['/v1/session', '/v1/setup', '/v1/oidc/start'];
const RANK = { viewer: 0, operator: 1, administrator: 2 };

export const app = $state({
	/** `undefined` until it is known, `null` without a login. */
	me: undefined,
	/** The configuration as the API shows it: text, settings, base. */
	config: null,
	/** A short message at the bottom. */
	notice: null,
	/** Set while a call waits until somebody has logged in again. */
	again: null
});

export const may = (role) => !!app.me && RANK[app.me.role] >= RANK[role];

export class Failure extends Error {
	constructor(status, { error, wait, login } = {}) {
		super(clean(error || `the gateway answers with status ${status}`));
		Object.assign(this, { status, wait, login });
	}
}

let timer;
export function tell(text, { wrong = false, undo = null } = {}) {
	clearTimeout(timer);
	app.notice = { text, wrong, undo };
	timer = setTimeout(() => (app.notice = null), wrong ? 15000 : 8000);
}

/** Nobody is logged in any more. The next one may see less, so nothing stays. */
function forget() {
	app.again?.failed();
	Object.assign(app, { me: null, config: null, again: null, notice: null });
}

const query = (parameters) => {
	const pairs = Object.entries(parameters ?? {}).filter(([, value]) => value !== undefined && value !== null && value !== '');
	return pairs.length ? `?${new URLSearchParams(pairs)}` : '';
};

async function send(method, path, { parameters, body, automatic, signal } = {}) {
	const headers = automatic ? { 'x-automatic': '1' } : {};
	let response;
	try {
		response = await fetch(path + query(parameters), { method, headers, body, signal, cache: 'no-store' });
	} catch (error) {
		if (error.name === 'AbortError') throw error;
		throw new Failure(0, { error: 'the gateway does not answer' });
	}
	if (response.ok) return response;
	const failure = new Failure(response.status, await response.json().catch(() => ({})));
	// Not after a wrong password, when somebody only logs in again.
	if (response.status === 401 && !(method === 'POST' && ENTRANCE.includes(path))) forget();
	throw failure;
}

/** One call. If it needs a new login, it asks for one and tries once more. */
export async function call(method, path, options) {
	try {
		return await send(method, path, options);
	} catch (failure) {
		if (!failure.login) throw failure;
		await new Promise((done, failed) => (app.again = { done, failed: () => failed(failure) }));
		return await send(method, path, options);
	}
}
export const get = async (path, options) => (await call('GET', path, options)).json();
export const post = async (path, options) => (await call('POST', path, options)).json();

/** Lines of JSON as they arrive. An empty part says that there is nothing (more) at the moment. */
export async function lines(path, options, each) {
	const reader = (await call('GET', path, options)).body.pipeThrough(new TextDecoderStream()).getReader();
	let rest = '';
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		const parts = (rest + value).split('\n');
		rest = parts.pop();
		const found = parts.filter(Boolean).map((line) => JSON.parse(line));
		each(found);
	}
	if (rest) each([JSON.parse(rest)]);
}

export async function login(user, password, code) {
	const body = JSON.stringify({ user, password, code });
	app.me = await post('/v1/session', { body });
}
export async function logout() {
	try {
		await call('DELETE', '/v1/session');
	} catch (error) {
		// The session goes on, and the page must not say something else.
		if (error.status !== 401) throw error;
	}
	forget();
}
/** Leaves this page for that of the provider. */
export async function provider(options) {
	const { url } = await post('/v1/oidc/start', { body: JSON.stringify(options) });
	location.assign(url);
}

/** Asks, and uses the answer unless somebody has asked again since: answers can overtake each other. */
export function newest(ask, use) {
	let last = 0;
	return async () => {
		const mine = ++last;
		const answer = await ask();
		if (mine === last) use(answer);
	};
}

export const loadConfig = newest(() => get('/v1/settings'), (config) => (app.config = config));
/** Whether the policy comes from another instance, so that it can only be changed there. */
export const follows = () => !!app.config?.settings.follow;
export const entries = (table) => app.config?.settings[table] ?? [];
export const groupNames = () => [...new Set(['default', ...entries('group').map((group) => group.name)])];

/** Work that ends with another version, and gives the message about it. Whoever reads that may start the next change
 * at once, so the page must have the new version before: from the old one, the change would be refused. */
async function activate(work) {
	let message;
	try {
		message = await work();
	} finally {
		try {
			await loadConfig();
		} finally {
			if (message) tell(...message);
		}
	}
}

/** Makes a text the active configuration, if nobody else was faster. */
export async function apply(text, base) {
	await activate(async () => {
		const { version, checked } = await (await call('PUT', '/v1/config', { parameters: { base }, body: text })).json();
		const warnings = checked.warnings.map(({ place, what }) => clean(place ? `${place}: ${what}` : what));
		return [[`Version ${version} is active.`, ...warnings].join(' '), { undo: version > 1 ? version : null }];
	});
}
/** Carries out changes, which count from the configuration that is shown. */
export async function change(changes) {
	const { base } = app.config;
	try {
		const { text } = await post('/v1/config/edit', { parameters: { base }, body: JSON.stringify(changes) });
		await apply(text, base);
	} catch (failure) {
		if (failure.status === 409) await loadConfig();
		throw failure;
	}
}
/** With `from`, only this version is taken back, and not that of somebody else. */
export async function rollback(from) {
	await activate(async () => {
		const { version } = await post('/v1/config/rollback', { parameters: { from } });
		return [`Version ${version} is active again.`];
	});
}

/** Allows or blocks exactly this name, and looks whether this was enough. */
export async function decide({ name, type, client }, action) {
	await change([{ do: 'name', name, action }]);
	if (!client) return;
	const { status, reason: why, paused } = await get('/v1/explain', { parameters: { name, type, client } });
	if ((status === 'blocked') === (action === 'block') || paused) return;
	tell(`The rule is there, but the name is still ${status}${reason(why) ? `, because of: ${reason(why)}` : ''}.`, { wrong: true });
}

/** Puts a device or network into a group, and takes it out of all others. */
export function assign(client, name) {
	const changes = [];
	const groups = entries('group');
	groups.forEach((group, at) => {
		const clients = group.clients ?? [];
		if (group.name !== name && clients.includes(client)) {
			changes.push({ do: 'change', table: 'group', at, set: { clients: clients.filter((other) => other !== client) } });
		}
		if (group.name === name && !clients.includes(client) && name !== 'default') {
			changes.push({ do: 'change', table: 'group', at, set: { clients: [...clients, client] } });
		}
	});
	return changes.length ? change(changes) : Promise.resolve();
}

/** Work that a button starts. An error is shown at the bottom. */
export async function attempt(work) {
	try {
		return await work();
	} catch (error) {
		if (error.name !== 'AbortError') tell(error.message, { wrong: true });
	}
}

/** The page and its parameters, from the part of the address behind #/ */
export const place = $state({ page: '', query: {} });
export function look() {
	const [page, query] = location.hash.replace(/^#\/?/, '').split('?');
	Object.assign(place, { page, query: Object.fromEntries(new URLSearchParams(query)) });
}
export const link = (page, parameters) => `#/${page}${query(parameters)}`;

/** Runs again and again while somebody can see the page. Returns how to stop it. */
export function often(work, seconds) {
	const run = () => document.hidden || work();
	const clock = setInterval(run, seconds * 1000);
	document.addEventListener('visibilitychange', run);
	return () => {
		clearInterval(clock);
		document.removeEventListener('visibilitychange', run);
	};
}
