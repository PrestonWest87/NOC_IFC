import type { BrandingSettings } from "../utils/branding";
import { getBrandIcon } from "../utils/branding";

export function BrandMark({ branding, className }: { branding: BrandingSettings; className?: string }) {
  if (branding.logo_data_url) {
    return <img src={branding.logo_data_url} alt="" className={className} />;
  }
  const Icon = getBrandIcon(branding.app_icon);
  return <Icon className={className} strokeWidth={1.7} aria-hidden />;
}
