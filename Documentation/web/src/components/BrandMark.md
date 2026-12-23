# `BrandMark`

**Source:** [`web/src/components/BrandMark.tsx`](../../../../web/src/components/BrandMark.tsx)

Shared organization mark for the signed-out frame, application navigation, and printable reports. Its `variant` selects the favicon, dark-background logo, or light-background logo; the shell uses the favicon (then the dark mark), while printable covers use their matching background logo. The light mark retains the legacy single-logo alias; missing assets fall back to the curated Lucide app icon. The shell's favicon variant uses the same asset as the browser tab; the caller supplies size/layout classes and background, while the component does not choose theme or status colors.
