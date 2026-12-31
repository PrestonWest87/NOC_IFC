const THEME_STORAGE_KEY = "noc-ifc-theme";

const themeToggle = document.querySelector("#theme-toggle");
const themeColor = document.querySelector('meta[name="theme-color"]');

function applyTheme(theme, persist = false) {
  const isLight = theme === "light";
  document.documentElement.dataset.theme = isLight ? "light" : "dark";

  if (themeToggle) {
    themeToggle.checked = isLight;
  }

  themeColor?.setAttribute("content", isLight ? "#f0f3f6" : "#0b1117");

  if (persist) {
    try {
      localStorage.setItem(THEME_STORAGE_KEY, isLight ? "light" : "dark");
    } catch {
      // The selected theme still applies for this page when storage is unavailable.
    }
  }
}

if (themeToggle) {
  applyTheme(document.documentElement.dataset.theme === "light" ? "light" : "dark");
  themeToggle.addEventListener("change", () => {
    applyTheme(themeToggle.checked ? "light" : "dark", true);
  });
}

// Close the compact navigation after choosing an in-page link.
document.querySelectorAll(".mobile-nav a").forEach((link) => {
  link.addEventListener("click", () => {
    link.closest("details")?.removeAttribute("open");
  });
});

const imageDialog = document.querySelector("#image-lightbox");
const enlargedImage = document.querySelector("#lightbox-image");
const imageDialogTitle = document.querySelector("#lightbox-title");
const imageDialogDescription = document.querySelector("#lightbox-description");
const imageDialogClose = imageDialog?.querySelector(".lightbox-close");
let imageDialogOpener = null;

imageDialog?.addEventListener("close", () => {
  enlargedImage?.removeAttribute("src");
  imageDialogOpener?.focus();
  imageDialogOpener = null;
});

imageDialog?.addEventListener("click", (event) => {
  if (event.target !== imageDialog) {
    return;
  }

  const bounds = imageDialog.getBoundingClientRect();
  const clickedOutside =
    event.clientX < bounds.left ||
    event.clientX > bounds.right ||
    event.clientY < bounds.top ||
    event.clientY > bounds.bottom;

  if (clickedOutside) {
    imageDialog.close();
  }
});

imageDialogClose?.addEventListener("click", () => imageDialog.close());

document.querySelectorAll(".screen-image").forEach((link) => {
  link.addEventListener("click", (event) => {
    if (
      !imageDialog ||
      typeof imageDialog.showModal !== "function" ||
      !enlargedImage ||
      !imageDialogTitle ||
      !imageDialogDescription
    ) {
      // Without dialog support, the link still opens the image in this tab.
      return;
    }

    event.preventDefault();
    const thumbnail = link.querySelector("img");
    imageDialogOpener = link;
    enlargedImage.src = link.href;
    enlargedImage.alt = thumbnail?.alt ?? "";
    imageDialogTitle.textContent = link.dataset.lightboxTitle || "Workspace screenshot";
    imageDialogDescription.textContent =
      link.dataset.lightboxDescription || "This enlarged image uses synthetic example records.";
    imageDialog.showModal();
    imageDialogClose?.focus();
  });
});
