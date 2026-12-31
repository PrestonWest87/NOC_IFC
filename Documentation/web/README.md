# React frontend source documentation

Pages under `src/` mirror `web/src/`. Route pages also cover their `pages/<feature>/` folder; `pages/admin/`, `components/ui/`, and `components/widgets/` have folder pages. Each owner page names the source files it covers. See the [coverage rules](../engineering/CODE_REFERENCE.md).

Notable cross-cutting references:

- [Frontend architecture](../architecture/FRONTEND.md) describes routing, state, page permissions, and backend interactions.
- [Page help](src/utils/pageHelp.md) and its [dialog](src/components/PageHelp.md) describe permission-filtered in-app help.
- [Interactive tooltips](src/components/InteractiveTooltipLayer.md) describes shared hover and keyboard-focus guidance.
- [Safe console logging](src/utils/safeConsole.md) and [safe URLs](src/utils/safeUrl.md) describe frontend data-handling helpers.
- [Microsoft sign-in callback](src/pages/MicrosoftSsoCallbackPage.md) describes browser-side sign-in completion.
