import type { BrandingSettings } from "../utils/branding";
import { getBrandIcon } from "../utils/branding";

export function BrandMark({
  branding,
  className,
  variant = "light-background",
}: {
  branding: BrandingSettings;
  className?: string;
  variant?: "favicon" | "dark-background" | "light-background";
}) {
  const image = variant === "favicon"
    ? branding.favicon_data_url || branding.logo_dark_background_data_url
    : variant === "dark-background"
      ? branding.logo_dark_background_data_url || branding.favicon_data_url
      : branding.logo_light_background_data_url || branding.logo_data_url || branding.favicon_data_url;
  if (image) {
    return <img src={image} alt="" className={className} />;
  }
  const Icon = getBrandIcon(branding.app_icon);
  return <Icon className={className} strokeWidth={1.7} aria-hidden />;
}
