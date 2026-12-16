# `IncidentBriefDialog.tsx`

**Source:** [`web/src/pages/fiber-incidents/IncidentBriefDialog.tsx`](../../../../../web/src/pages/fiber-incidents/IncidentBriefDialog.tsx)

Opened from an active incident card's **Brief** button. Shows the incident's saved AI brief with its Central generation time and, for holders of `reports.generate`, Generate/Regenerate with live progress. Generation reuses the dashboard `useBriefGeneration` hook with a per-incident session key, so progress resumes when the dialog reopens. While AI is off the button is disabled and an empty brief shows the shared AI-off state.
