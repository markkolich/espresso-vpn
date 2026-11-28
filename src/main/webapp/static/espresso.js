/*
 * Espresso's status pages, made live. Every page works without this: they are server-rendered,
 * and fall back to a <noscript> meta refresh.
 *
 * - Pages with <body data-refresh="millis"> fetch themselves on that interval and swap in the new
 *   <main> and <footer>, so the page updates without a reload, keeping its scroll position.
 * - A device page's live connections (#live) are fetched from #live's data-src every two seconds.
 *   Each row carries its raw numbers as data attributes; from two fetches in a row this works
 *   out each connection's current rate, and it sorts the rows by whichever heading was tapped.
 *   The table survives the page refresh above, so its rates and sort do too.
 *
 * Both pause while the page is hidden.
 */
(() => {
  "use strict";

  if (!window.fetch || !window.DOMParser) {
    return;
  }

  const LIVE_POLL_MILLIS = 2000;

  const fetchText = async (url) => {
    const response = await fetch(url, {cache: "no-store"});
    if (!response.ok) {
      throw new Error(`${url}: ${response.status}`);
    }
    return response.text();
  };

  // Calls task, then again delayMillis after each run finishes, skipping runs while hidden.
  const every = (delayMillis, task) => {
    const run = async () => {
      if (!document.hidden) {
        try {
          await task();
        } catch (e) {
          // A missed refresh is harmless: the next one tries again.
        }
      }
      setTimeout(run, delayMillis);
    };
    setTimeout(run, delayMillis);
  };

  // The page refresh.

  const refreshPage = async () => {
    const fresh = new DOMParser().parseFromString(await fetchText(location.href), "text/html");
    const main = document.querySelector("main");
    const next = fresh.querySelector("main");
    if (!main || !next) {
      return;
    }
    // Keep the live table, with its rates and sort, in place of the copy the page came with.
    const live = document.getElementById("live");
    const slot = next.querySelector("#live");
    if (live && slot) {
      slot.replaceWith(live);
    }
    main.replaceWith(document.adoptNode(next));
    const footer = document.querySelector("footer");
    const nextFooter = fresh.querySelector("footer");
    if (footer && nextFooter) {
      footer.replaceWith(document.adoptNode(nextFooter));
    }
    document.title = fresh.title;
  };

  // The live connections.

  let previous = new Map();
  let sortKey = "rate";
  let descending = true;

  const rateText = (bitsPerSecond) => {
    if (bitsPerSecond >= 1e6) {
      return `${(bitsPerSecond / 1e6).toFixed(1)} Mbit/s`;
    }
    if (bitsPerSecond >= 1e3) {
      return `${Math.round(bitsPerSecond / 1e3)} kbit/s`;
    }
    return `${Math.round(bitsPerSecond)} bit/s`;
  };

  const value = (row, key) => {
    if (key === "host") {
      return row.dataset.host;
    }
    if (key === "total") {
      return Number(row.dataset.down) + Number(row.dataset.up);
    }
    return Number(row.dataset[key]);
  };

  const sortRows = (live) => {
    const body = live.querySelector("tbody");
    if (body) {
      const rows = [...body.rows];
      rows.sort((a, b) => {
        const order = sortKey === "host"
          ? value(a, sortKey).localeCompare(value(b, sortKey))
          : value(a, sortKey) - value(b, sortKey);
        return descending ? -order : order;
      });
      body.append(...rows);
    }
    for (const th of live.querySelectorAll("th[data-sort]")) {
      th.classList.toggle("sorted", th.dataset.sort === sortKey);
    }
  };

  // Works out each row's rate from the previous fetch, then sorts.
  const showRates = (live) => {
    const now = performance.now();
    const seen = new Map();
    for (const row of live.querySelectorAll("tbody tr")) {
      const bytes = value(row, "total");
      const before = previous.get(row.dataset.id);
      const rate = before ? Math.max(0, bytes - before.bytes) * 8000 / (now - before.time) : null;
      row.dataset.rate = String(rate === null ? 0 : rate);
      row.querySelector(".rate").textContent = rate === null ? "–" : rateText(rate);
      seen.set(row.dataset.id, {bytes, time: now});
    }
    previous = seen;
    sortRows(live);
  };

  const refreshLive = async () => {
    const live = document.getElementById("live");
    if (live) {
      live.innerHTML = await fetchText(live.dataset.src);
      showRates(live);
    }
  };

  document.addEventListener("click", (event) => {
    const th = event.target.closest("#live th[data-sort]");
    if (!th) {
      return;
    }
    const key = th.dataset.sort;
    // The same heading again reverses the order; a new one starts biggest first (A to Z for hosts).
    descending = key === sortKey ? !descending : key !== "host";
    sortKey = key;
    sortRows(document.getElementById("live"));
  });

  const start = () => {
    const refresh = Number(document.body.dataset.refresh);
    if (refresh > 0) {
      every(refresh, refreshPage);
    }
    const live = document.getElementById("live");
    if (live) {
      showRates(live);
      every(LIVE_POLL_MILLIS, refreshLive);
    }
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
