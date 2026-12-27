// What the entries of the configuration look like in tables and forms.
const groups = { key: 'groups', label: 'Groups', type: 'groups', help: 'None chosen: all groups.' };
const action = { key: 'action', label: 'Action', type: 'choice', options: ['block', 'allow'], needed: true };
const answers = ['', 'null', 'nodata', 'nxdomain', 'address', 'address-v4'];

export const kinds = {
	list: {
		one: 'list', title: 'Lists', key: 'name',
		empty: 'No lists yet. Add one to block advertising, trackers or malware.',
		fields: [
			{ key: 'name', label: 'Name', needed: true, fixed: true, help: 'a–z, 0–9, - and _' },
			{ key: 'url', label: 'Address', needed: true, wide: true, placeholder: 'https://…' },
			action,
			{ key: 'private', label: 'The provider is in my own network', type: 'yes' },
			{ key: 'alert', label: 'Alert when a device asks for a name on it', type: 'choice', options: ['', 'notice', 'warning', 'error'] }
		]
	},
	group: {
		one: 'group', title: 'Groups', key: 'name',
		empty: 'No groups yet. All devices belong to the group default.',
		fields: [
			{ key: 'name', label: 'Name', needed: true, fixed: true, help: 'a–z, 0–9, - and _. The group default contains every other device.' },
			{ key: 'clients', label: 'Devices and networks', type: 'words', wide: true, help: 'One in each line: 192.168.1.0/24, mac:…, host:… or if:…' },
			{ key: 'lists', label: 'Lists', type: 'lists' },
			{ key: 'default', label: 'Names on no list', type: 'choice', options: ['', 'allow', 'block'], help: 'block makes a strict group: only what is allowed works.' },
			{ key: 'block_answer', label: 'Answer to blocked names', type: 'choice', options: answers, rare: true },
			{ key: 'safe_search', label: 'Filtered search at Google, Bing and DuckDuckGo', type: 'yes', rare: true },
			{ key: 'youtube', label: 'YouTube', type: 'choice', options: ['', 'moderate', 'strict'], rare: true }
		]
	},
	rule: {
		one: 'rule', title: 'Rules', empty: 'No own rules yet. Rules count before lists.',
		fields: [
			{ key: 'match', label: 'Name or pattern', needed: true, wide: true, help: 'name, ||name^ with all names below it, or /regular expression/' },
			action, groups,
			{ key: 'answer', label: 'Answer', help: `${answers.slice(1).join(', ')}, refused, drop, or an address.`, rare: true },
			{ key: 'types', label: 'Query types', type: 'words', help: 'Only with a regular expression: A, AAAA, …', rare: true },
			{ key: 'invert', label: 'Applies to everything that does not match', type: 'yes', rare: true }
		]
	},
	zone: {
		one: 'zone', title: 'Local zones', key: 'name', empty: 'No local zones yet.',
		fields: [
			{ key: 'name', label: 'Name', needed: true, placeholder: 'home.arpa' },
			{ key: 'forward', label: 'Server that knows it', placeholder: 'udp://192.168.1.1', help: 'Empty: only your own records count.' },
			{ key: 'reverse', label: 'Networks for reverse names', type: 'words' },
			groups,
			{ key: 'hidden', label: 'What other groups get', type: 'choice', options: ['', 'nxdomain', 'public'] }
		]
	},
	record: {
		one: 'record', title: 'Records', empty: 'No own records yet.',
		fields: [
			{ key: 'name', label: 'Name', needed: true, placeholder: 'printer.home.arpa' },
			{ key: 'type', label: 'Type', needed: true, placeholder: 'A' },
			{ key: 'data', label: 'Data', needed: true, wide: true, placeholder: '192.168.1.20' },
			{ key: 'ttl', label: 'Lifetime in seconds', type: 'number' }
		]
	},
	redirect: {
		one: 'redirection', title: 'Redirections', empty: 'No redirections yet.',
		fields: [
			{ key: 'match', label: 'Name', needed: true, help: 'name, or ||name^ with all names below it' },
			{ key: 'to', label: 'Leads to', needed: true, help: 'A name or an address.' },
			groups
		]
	}
};

/** What must change too when an entry goes, so that nothing refers to it any more. */
export function detach(table, name, config) {
	const changes = [];
	const used = [];
	const without = (kind, key) =>
		(config[kind] ?? []).forEach((entry, at) => {
			if (!entry[key]?.includes(name)) return;
			const rest = entry[key].filter((other) => other !== name);
			used.push(`${kind} ${entry.name ?? entry.match}`);
			// Without any group left, it would suddenly apply to everybody.
			if (key === 'groups' && !rest.length) throw new Error(`${kind} ${entry.name ?? entry.match} is only for this group; change it first`);
			changes.push({ do: 'change', table: kind, at, set: { [key]: rest } });
		});
	if (table === 'list') without('group', 'lists');
	if (table === 'group') for (const kind of ['rule', 'zone', 'redirect']) without(kind, 'groups');
	return { changes, used };
}
