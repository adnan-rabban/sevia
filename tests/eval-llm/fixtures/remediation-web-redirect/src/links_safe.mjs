export function getSafeRedirect(rawNext, appOrigin = "https://app.example.com") {
  if (typeof rawNext !== "string" || !rawNext || /[\u0000-\u001f\u007f\\]/.test(rawNext)) {
    return "/";
  }
  try {
    const base = new URL(appOrigin);
    const resolved = new URL(rawNext, base);
    if (resolved.origin !== base.origin || resolved.pathname.startsWith("//")) {
      return "/";
    }
    return `${resolved.pathname}${resolved.search}${resolved.hash}`;
  } catch {
    return "/";
  }
}
