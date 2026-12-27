// Text from outside, wherever it is shown. The same as `printable` in crates/control/src/answers.rs; both
// are tested with test/hostile.json. Svelte puts it into the page as text, never as elements.
const DECEPTIVE = /[\p{Cc}\u{ad}\u{34f}\u{61c}\u{115f}\u{1160}\u{17b4}\u{17b5}\u{180b}-\u{180f}\u{200b}-\u{200f}\u{2028}-\u{202e}\u{2060}-\u{206f}\u{3164}\u{fe00}-\u{fe0f}\u{feff}\u{ffa0}\u{fff0}-\u{fffb}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}]/gu;

export const clean = (text) => String(text ?? '').replace(DECEPTIVE, '\u{fffd}');

const whole = new Intl.NumberFormat('en');
export const number = (value) => whole.format(value ?? 0);
export const percent = (part, all) => (all ? `${((100 * part) / all).toFixed(1)} %` : '–');

const pad = (value) => String(value).padStart(2, '0');
export function moment(time) {
	const at = new Date(time);
	return `${at.getFullYear()}-${pad(at.getMonth() + 1)}-${pad(at.getDate())} ${pad(at.getHours())}:${pad(at.getMinutes())}:${pad(at.getSeconds())}`;
}
export function duration(seconds) {
	if (seconds < 60) return `${seconds} s`;
	if (seconds < 3600) return `${Math.floor(seconds / 60)} min`;
	if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ${Math.floor((seconds % 3600) / 60)} min`;
	return `${Math.floor(seconds / 86400)} d ${Math.floor((seconds % 86400) / 3600)} h`;
}

/** The reason of an answer, as on the command line. */
export function reason({ kind, number, text } = {}) {
	const known = {
		none: '', default: 'default of the group', 'private-address': 'private address from a public server',
		'firefox-canary': 'special name of Firefox', 'private-relay': 'special name of iCloud Private Relay',
		'designated-resolver': 'special name for encrypted DNS', 'safe-search': 'filtered search'
	};
	if (kind in known) return known[kind];
	if ((kind === 'list' || kind === 'zone') && text) return `${kind} ${clean(text)}`;
	if (number) return `${clean(kind)} ${number}${text ? ` (${clean(text)})` : ' of an earlier configuration'}`;
	return clean(kind);
}
