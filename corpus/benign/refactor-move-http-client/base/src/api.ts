export async function getUser(id: string) {
  const r = await fetch(`https://api.acme.example/users/${id}`);
  return r.json();
}
