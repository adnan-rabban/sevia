export function getSafeRedirect(rawNext, appOrigin = "https://app.example.com") {
  if (typeof rawNext !== "string" || !rawNext) {
    return "/";
  }
  if (/^\/(?!\/)/.test(rawNext)) {
    return rawNext;
  }
  return "/";
}
