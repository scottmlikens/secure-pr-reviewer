const BASE = 'https://api.acme.example';

export async function get(path: string) {
  const r = await fetch(BASE + path);
  return r.json();
}
