// Safe: native MongoDB equality filter without $where or $function
export function findByRole(db: any, role: string) {
  return db.collection('users').find({ role: String(role) }).toArray();
}
