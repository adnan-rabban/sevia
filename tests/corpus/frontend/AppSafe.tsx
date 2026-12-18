import React from "react";
import DOMPurify from "dompurify";

export function SafeBioCard({ bioHtml }: { bioHtml: string }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(bioHtml) }} />;
}

export function notifyParentSafe(payload: { state: string }) {
  window.parent.postMessage(payload, "https://app.example.com");
}

export function SafePreviewFrame({ url }: { url: string }) {
  return <iframe src={url} sandbox="allow-scripts" title="Isolated Preview" />;
}
