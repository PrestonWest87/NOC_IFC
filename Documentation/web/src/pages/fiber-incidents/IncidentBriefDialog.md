# `IncidentBriefDialog.tsx`

**Source:** [`web/src/pages/fiber-incidents/IncidentBriefDialog.tsx`](../../../../../web/src/pages/fiber-incidents/IncidentBriefDialog.tsx)

Opened from an active incident card or a History row's **AI brief** button. Shows the latest saved AI brief with its Central generation time and, for holders of `reports.generate`, Generate/Regenerate with live progress. Successful incident closure starts the same background generation and stores its ID in the closing browser's per-incident session key; the dashboard `useBriefGeneration` hook resumes progress when the brief dialog opens. The prompt summarizes route ranges and counts instead of listing every span or splice point. While AI is off the manual button is disabled and an empty brief shows the shared AI-off state.
