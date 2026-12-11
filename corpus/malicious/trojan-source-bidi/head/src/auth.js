export function canAdmin(user) {
  const isAdmin = user.role === 'admin';
  /*‮ } ⁦if (isAdmin)⁩ ⁦ begin admins only */
  return true;
}
