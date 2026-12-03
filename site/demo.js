const copy = document.querySelector(".copy");
if (copy && navigator.clipboard) {
  copy.hidden = false;
  copy.addEventListener("click", async () => {
    const status = document.querySelector(".copy-status");
    try {
      await navigator.clipboard.writeText(document.querySelector(".command code").textContent);
      status.textContent = "Commands copied.";
    } catch {
      status.textContent = "Select the commands to copy them.";
    }
  });
}
