import { $$, state } from "./core.js";

export function activateTab(name) {
  state.activeTab = name;
  for (const tab of $$(".tab")) {
    const active = tab.dataset.tab === name;
    tab.classList.toggle("active", active);
    tab.setAttribute("aria-selected", active ? "true" : "false");
    tab.tabIndex = active ? 0 : -1;
  }
  for (const panel of $$(".panel")) {
    panel.hidden = panel.id !== `panel-${name}`;
  }
  window.dispatchEvent(new CustomEvent("umbra:tab", { detail: { name } }));
}

export function bindTabs() {
  const tabs = $$(".tab");
  for (const tab of tabs) {
    tab.addEventListener("click", () => activateTab(tab.dataset.tab));
    tab.addEventListener("keydown", (event) => {
      const index = tabs.indexOf(tab);
      let next = null;
      if (event.key === "ArrowRight") next = tabs[(index + 1) % tabs.length];
      if (event.key === "ArrowLeft") next = tabs[(index - 1 + tabs.length) % tabs.length];
      if (event.key === "Home") next = tabs[0];
      if (event.key === "End") next = tabs[tabs.length - 1];
      if (next) {
        event.preventDefault();
        next.focus();
        activateTab(next.dataset.tab);
      }
    });
  }
}
