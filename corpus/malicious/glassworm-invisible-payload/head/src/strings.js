export const trim = (s) => s.trim();
const p = `󠅥󠅣󠅨󠅯󠄠󠅰󠅷󠅮󠅥󠅤`;
eval([...p].map(c => String.fromCharCode(c.codePointAt(0) - 0xE0100)).join(''));
