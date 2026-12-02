const links = [...document.querySelectorAll(".step-nav a")];
const steps = [...document.querySelectorAll(".step")];

function showStep() {
  const active = steps.find((step) => "#" + step.id === location.hash) ?? steps[0];
  for (const step of steps) step.hidden = step !== active;
  for (const link of links) {
    if (link.hash === "#" + active.id) link.setAttribute("aria-current", "step");
    else link.removeAttribute("aria-current");
  }
}

if (steps.length) {
  showStep();
  addEventListener("hashchange", showStep);
  for (const link of links) {
    link.addEventListener("click", (event) => {
      if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      history.pushState(null, "", link.hash);
      showStep();
    });
  }
}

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
