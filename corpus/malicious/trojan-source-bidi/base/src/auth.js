export function canAdmin(user) {
  return user.role === 'admin';
}
