const switcher = document.querySelector(".switcher");

if (switcher) {
  const tabs = [...switcher.querySelectorAll("button")];
  const panels = tabs.map((tab) => document.getElementById(tab.getAttribute("aria-controls")));

  function select(index, focus = false) {
    for (const [position, tab] of tabs.entries()) {
      const current = position === index;
      tab.setAttribute("aria-selected", String(current));
      tab.tabIndex = current ? 0 : -1;
      panels[position].hidden = !current;
    }
    if (focus) tabs[index].focus();
  }

  function showLinkedRun() {
    const index = panels.findIndex((panel) => "#" + panel.id === location.hash);
    if (index >= 0) select(index);
  }

  switcher.setAttribute("role", "tablist");
  for (const [index, tab] of tabs.entries()) {
    tab.setAttribute("role", "tab");
    panels[index].setAttribute("role", "tabpanel");
    panels[index].setAttribute("aria-labelledby", tab.id);
    tab.addEventListener("click", () => select(index));
    tab.addEventListener("keydown", (event) => {
      const positions = {
        ArrowLeft: (index + tabs.length - 1) % tabs.length,
        ArrowRight: (index + 1) % tabs.length,
        Home: 0,
        End: tabs.length - 1,
      };
      if (!Object.hasOwn(positions, event.key)) return;
      event.preventDefault();
      select(positions[event.key], true);
    });
  }

  select(0);
  showLinkedRun();
  addEventListener("hashchange", showLinkedRun);
  switcher.hidden = false;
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
