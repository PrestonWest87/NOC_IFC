const PRINT_MODE_CLASS = "regional-brief-printing";

/** Open the native print dialog for the single print-only report mounted in the Regional Grid. */
export function printRegionalReport(title: string) {
  const previousTitle = document.title;
  let restored = false;
  const restore = () => {
    if (restored) return;
    restored = true;
    document.title = previousTitle;
    document.body.classList.remove(PRINT_MODE_CLASS);
  };

  document.title = title;
  document.body.classList.add(PRINT_MODE_CLASS);
  window.addEventListener("afterprint", restore, { once: true });
  window.print();
  if (!("onafterprint" in window)) restore();
}
