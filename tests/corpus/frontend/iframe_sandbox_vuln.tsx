import React from "react";

export function PreviewFrame({ url }: { url: string }) {
  return <iframe src={url} sandbox="allow-scripts allow-same-origin" title="Preview" />;
}
