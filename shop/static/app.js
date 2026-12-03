/* UI behaviour only. Every form still works without JavaScript, and validation here is
   a convenience: the server decides what is allowed.
   Kept in a file (no inline scripts) so it runs under the secure mode CSP. */
(function () {
  "use strict";
  const all = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  document.documentElement.classList.add("js");
  all("[data-js]").forEach((el) => { el.hidden = false; });

  // Mobile menu
  const toggle = document.querySelector(".menu-toggle");
  const nav = document.querySelector(".site-nav");
  if (toggle && nav) {
    toggle.addEventListener("click", () => {
      toggle.setAttribute("aria-expanded", String(nav.classList.toggle("open")));
    });
  }

  // Dismissable messages
  all(".toast").forEach((toast) => {
    toast.querySelector("button").addEventListener("click", () => toast.remove());
    setTimeout(() => toast.remove(), 6000);
  });

  // Quantity stepper
  all(".stepper").forEach((stepper) => {
    const input = stepper.querySelector("input");
    all("button", stepper).forEach((button) => {
      button.addEventListener("click", () => {
        const next = (parseInt(input.value, 10) || 1) + Number(button.dataset.step);
        input.value = Math.min(Number(input.max), Math.max(Number(input.min), next));
      });
    });
  });

  // Show or hide password
  all("[data-toggle-password]").forEach((button) => {
    button.addEventListener("click", () => {
      const input = button.parentElement.querySelector("input");
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      button.textContent = show ? "Hide" : "Show";
    });
  });

  // Product sorting
  const sort = document.getElementById("sort");
  const grid = document.getElementById("product-grid");
  if (sort && grid) {
    const original = all(".product-card", grid);
    sort.addEventListener("change", () => {
      const cards = original.slice();
      const price = (card) => Number(card.dataset.price);
      if (sort.value === "low") cards.sort((a, b) => price(a) - price(b));
      if (sort.value === "high") cards.sort((a, b) => price(b) - price(a));
      if (sort.value === "name") cards.sort((a, b) => a.dataset.name.localeCompare(b.dataset.name));
      cards.forEach((card) => grid.appendChild(card));
    });
  }

  // Confirm destructive actions and stop double submission
  all("form[method='post']").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (form.dataset.confirm && !window.confirm(form.dataset.confirm)) {
        event.preventDefault();
        return;
      }
      all("button[type='submit']", form).forEach((button) => { button.disabled = true; });
    });
  });
  // Re-enable buttons when the user returns with the Back button.
  window.addEventListener("pageshow", () => {
    all("button[type='submit']").forEach((button) => { button.disabled = false; });
  });
})();
