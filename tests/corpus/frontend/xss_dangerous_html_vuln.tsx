import React from "react";

export function BioCard({ bioHtml }: { bioHtml: string }) {
  return <div dangerouslySetInnerHTML={{ __html: bioHtml }} />;
}
