import { get } from './http';

export async function getUser(id: string) {
  return get(`/users/${id}`);
}
