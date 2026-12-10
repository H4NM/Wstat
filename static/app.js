// Keep the unattended monitor current without requiring user interaction.
setInterval(() => window.location.reload(), 60000);

// Keep source rows readable if an icon service or a publisher icon is unavailable.
document.querySelectorAll('img[data-fallback]').forEach(icon => {
  const fallback = () => {
    if (icon.dataset.fallback) {
      const url = icon.dataset.fallback;
      delete icon.dataset.fallback;
      icon.src = url;
    }
  };
  icon.addEventListener('error', fallback);
  if (icon.complete && icon.naturalWidth === 0) fallback();
});
