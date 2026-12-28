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
			{ key: 'youtube', label: 'YouTube', type: 'choice', options: ['', 'moderate', 'strict'], rare: true },
			{ key: 'url_inspection', label: 'URL inspection: the gateway reads connections to hosts with rules for web addresses', short: 'URL inspection', type: 'yes', help: 'These devices must trust the certificate of the gateway. Tell the people who use them.' }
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
			{ key: 'forward', label: 'Server that knows it', placeholder: '192.168.1.1', help: 'Empty: only your own records count.' },
			{ key: 'reverse', label: 'Networks for reverse names', type: 'words' },
			groups,
			{ key: 'dhcp', label: 'Contains the names of devices that have their address from here', short: 'Names of devices', type: 'yes' },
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
	},
	url_rule: {
		one: 'web address', title: 'Rules for web addresses', empty: 'No rules for web addresses yet. Rules for whole names need no inspection.',
		fields: [
			{ key: 'host', label: 'Host', needed: true, wide: true, placeholder: 'www.example.com', help: 'name, or ||name^ with all names below it' },
			{ key: 'path', label: 'Path', wide: true, placeholder: '/folder/**', help: '* is a part of one folder, ** is everything. Empty: every path.' },
			{ ...action, options: ['block', 'allow', 'redirect', 'reroute'], help: 'redirect sends the browser elsewhere. With reroute, another server answers without the device noticing.' },
			{ key: 'to', label: 'Leads to', wide: true, placeholder: 'https://…', help: 'For redirect an address, for reroute only https:// and the server.' },
			groups,
			{ key: 'fallback', label: 'The whole host where the gateway cannot look', short: 'Otherwise', type: 'choice', options: ['', 'block', 'allow'], help: 'For devices without inspection, and while the gateway is not running. As usual: block.' },
			{ key: 'regex', label: 'Regular expression for the path', rare: true, help: 'Instead of a path.' },
			{ key: 'query', label: 'Parameters', type: 'words', rare: true, help: 'One in each line: name or name=value. All must be there.' },
			{ key: 'methods', label: 'Methods', type: 'words', rare: true, help: 'GET, POST, … Empty: all.' },
			{ key: 'status', label: 'Status of a redirection', type: 'number', rare: true, help: '302 or 307. Empty: 302.' },
			{ key: 'keep_login', label: 'The other server also gets cookies and logins', type: 'yes', rare: true },
			{ key: 'private', label: 'The server is in my own network', type: 'yes', rare: true }
		]
	},
	dhcp: {
		one: 'range', title: 'Ranges', key: 'interface',
		empty: 'The DHCP server is off: devices get their addresses from another one, for example the router.',
		fields: [
			{ key: 'interface', label: 'Interface', needed: true, fixed: true, placeholder: 'eth0', help: 'The network interface of this machine, which needs a fixed address of its own.' },
			{ key: 'range', label: 'First and last address', type: 'words', wide: true, needed: true, placeholder: '192.168.1.100\n192.168.1.200' },
			{ key: 'router', label: 'Router', placeholder: '192.168.1.1', help: 'Without it, devices reach only their own network.' },
			{ key: 'lease', label: 'Lease time', placeholder: '24h', help: 'Such as 30m, 24h or 7d. Empty: 24h.' },
			{ key: 'known_only', label: 'Only for devices with a fixed address', short: 'Only fixed', type: 'yes' },
			{ key: 'ipv6', label: 'Settings over IPv6 too', type: 'yes', rare: true },
			{ key: 'dns', label: 'DNS servers', type: 'words', rare: true, help: 'Empty: this machine. With others, devices go around the filter.' },
			{ key: 'domain', label: 'Domain', rare: true, help: 'Empty: that of the local zone with the names of devices.' },
			{ key: 'ntp', label: 'Time servers', type: 'words', rare: true },
			{ key: 'rapid_commit', label: 'Addresses with one question instead of two', type: 'yes', rare: true },
			{ key: 'with_others', label: 'Give addresses although another DHCP server answers', type: 'yes', rare: true, help: 'Two servers that do not know of each other can give one address to two devices.' }
		]
	}
};

/** What a leader decides for all its followers. */
export const SHARED = ['list', 'group', 'rule', 'zone', 'record', 'redirect', 'url_rule'];

/** What must change too when an entry goes, so that nothing refers to it any more. */
export function detach(table, name, config) {
	const changes = [];
	const used = [];
	const without = (kind, key) =>
		(config[kind] ?? []).forEach((entry, at) => {
			if (!entry[key]?.includes(name)) return;
			const rest = entry[key].filter((other) => other !== name);
			used.push(`${kind} ${entry.name ?? entry.match ?? entry.host}`);
			// Without any group left, it would suddenly apply to everybody.
			if (key === 'groups' && !rest.length) throw new Error(`${kind} ${entry.name ?? entry.match ?? entry.host} is only for this group; change it first`);
			changes.push({ do: 'change', table: kind, at, set: { [key]: rest } });
		});
	if (table === 'list') without('group', 'lists');
	if (table === 'group') {
		for (const kind of ['rule', 'zone', 'redirect', 'url_rule']) without(kind, 'groups');
		(config.dhcp ?? []).forEach(({ fixed }, at) => {
			const members = (fixed ?? []).filter((entry) => entry.group === name);
			if (!members.length) return;
			used.push(...members.map((entry) => `fixed address ${entry.address}`));
			const rest = fixed.map(({ group, ...entry }) => (group === name ? entry : { ...entry, ...(group && { group }) }));
			changes.push({ do: 'change', table: 'dhcp', at, set: { fixed: rest } });
		});
	}
	return { changes, used };
}
