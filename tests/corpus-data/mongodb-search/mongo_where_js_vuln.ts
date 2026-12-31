// Vulnerable: MongoDB server-side JavaScript $where operator
export function findByLegacyFilter(db: any, expr: string) {
  return db.collection('users').find({ $where: expr }).toArray();
}
