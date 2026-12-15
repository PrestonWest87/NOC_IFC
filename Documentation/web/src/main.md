# main.tsx

Application entry point. Initializes the theme, mounts the React root, and renders the App component inside StrictMode.

---

## Execution Flow

1. **`initTheme()`** is called synchronously from `./utils/theme` to apply the persisted theme before the first render, preventing flash of unstyled content.
2. **`ReactDOM.createRoot()`** is called on the DOM element with id `root`.
3. The root renders `<App />` wrapped in `<React.StrictMode>` for development-time checks (double-invocation of effects, deprecated API warnings).

## Imported Side Effects

| Import | Path | Purpose |
|--------|------|---------|
| `@fontsource-variable/inter`, `@fontsource-variable/jetbrains-mono` | npm | Self-hosted variable fonts behind `--font-sans` / `--font-mono` (no external font requests) |
| `./styles/index.css` | CSS | Stylesheet entry: Tailwind CSS v4 theme and utilities layered above `theme.css` and `themes.css`; see [index.css](styles/index.md) |

## Dependencies

- `React` from `react`
- `ReactDOM` from `react-dom/client`
- `App` from `./App` (default export)
- `initTheme` from `./utils/theme`
