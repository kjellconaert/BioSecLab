// Apply a saved light or dark theme before the app bundle loads.
// Kept as a local file (not an inline script) so the served workbench can use
// a strict Content-Security-Policy without inline script exceptions.
try {
  const storedTheme = localStorage.getItem('bioseclab-theme');
  if (storedTheme === 'light' || storedTheme === 'dark') {
    document.documentElement.dataset.theme = storedTheme;
  }
} catch {
  // Keep the default theme when storage is unavailable.
}
