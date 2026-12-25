// A box that scrolls (code, a wide table) can be reached with the Tab key, so the arrow keys move it: not every browser
// does that by itself. Only while it really scrolls, and not when something in it can be reached already.
(() => {
  const nl = () => document.documentElement.lang === "nl";
  const fix = () => {
    for (const box of document.querySelectorAll("pre,code,div,table")) {
      const over = box.scrollWidth > box.clientWidth + 1 || box.scrollHeight > box.clientHeight + 1;
      if (!over && !box.dataset.scrolls) continue;
      const style = getComputedStyle(box);
      const on = over && [style.overflowX, style.overflowY].some((o) => o === "auto" || o === "scroll") && box.clientWidth > 0;
      if (on && !box.dataset.scrolls && !box.hasAttribute("tabindex") && !box.querySelector("a[href],button,input,select,textarea,summary,[tabindex]")) {
        box.dataset.scrolls = "1";
        box.tabIndex = 0;
        if (box.tagName !== "TABLE" && !box.hasAttribute("role") && !box.hasAttribute("aria-label")) {
          box.dataset.scrolls = "2";
          box.setAttribute("role", "group");
          const table = box.querySelector("table");
          box.setAttribute("aria-label", nl() ? (table ? "Tabel, schuift" : "Tekst, schuift") : (table ? "Table, scrolls" : "Text, scrolls"));
        }
      } else if (!on && box.dataset.scrolls && box !== document.activeElement) {
        box.removeAttribute("tabindex");
        if (box.dataset.scrolls === "2") { box.removeAttribute("role"); box.removeAttribute("aria-label"); }
        delete box.dataset.scrolls;
      }
    }
  };
  let wait;
  const soon = () => { clearTimeout(wait); wait = setTimeout(fix, 300); };
  if (document.readyState === "complete") soon(); else addEventListener("load", soon);
  addEventListener("resize", soon);
  document.addEventListener("click", soon);
})();
