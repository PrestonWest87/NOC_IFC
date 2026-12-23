import { createPortal } from "react-dom";
import type { CSSProperties } from "react";
import { MarkdownContent } from "./MarkdownContent";
import { BrandMark } from "./BrandMark";
import { formatInChicago } from "../utils/timezone";
import { DEFAULT_BRANDING, useBranding } from "../utils/branding";
import { stripReportEmojis } from "../utils/reportText";

type ReportStyle = CSSProperties & {
  "--report-primary": string;
  "--report-accent": string;
};

export function ReportPrintDocument({
  title,
  department,
  content,
  generatedAt,
}: {
  title: string;
  department: string;
  content: string;
  generatedAt?: string | null;
}) {
  const query = useBranding();
  const branding = query.data ?? DEFAULT_BRANDING;
  const style: ReportStyle = {
    "--report-primary": branding.primary_color,
    "--report-accent": branding.accent_color,
  };
  const prepared = generatedAt ? formatInChicago(generatedAt) : formatInChicago(new Date().toISOString());

  return createPortal(
    <article className="report-print-document" style={style} aria-label={`${title} print report`}>
      <header className="report-print-cover">
        <div className="report-print-brand">
          <span className="report-print-mark" aria-hidden="true">
            <BrandMark branding={branding} className={branding.logo_data_url ? "max-h-9 max-w-20 object-contain" : "size-5"} />
          </span>
          <div><strong>{branding.organization_name}</strong><span>{branding.application_name}</span></div>
          {branding.pdf_classification_label && <span className="report-print-classification">{branding.pdf_classification_label}</span>}
        </div>
        <div className="report-print-heading">
          <p>{department}</p>
          <h1>{stripReportEmojis(title)}</h1>
        </div>
      </header>

      <div className="report-print-metadata">
        <div><span>Prepared</span><strong>{prepared} · America/Chicago</strong></div>
        <div><span>Organization</span><strong>{branding.organization_name}</strong></div>
      </div>

      <section className="report-print-content">
        <MarkdownContent content={stripReportEmojis(content)} />
      </section>

      {branding.pdf_footer && <footer className="report-print-footer">{branding.pdf_footer}</footer>}
    </article>,
    document.body,
  );
}
