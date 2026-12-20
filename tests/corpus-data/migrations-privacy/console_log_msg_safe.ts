export function debugLogin(user: { id: string; password: string }): void {
  console.log("Invalid user.password", { hasPassword: Boolean(user.password), pwLen: user.password?.length });
}
