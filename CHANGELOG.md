# Changelog

Notable changes to NetMap, newest first. One line per change, no commentary -
each bullet stays on a single line, since `/api/changelog` parses this
file with a simple line-based reader (see `app/main.py`).

## 2.10.0 - 2026-12-31

- New setting `NETMAP_FRAME_ANCESTORS`: the sites that may show NetMap inside a page of their own, such as a dashboard. Empty, the default, still means none.

## 2.9.4 - 2026-12-24

- Fixed: the Overview and an entry's explanation said "all behind Access" when the Cloudflare token could not read Access, or when Access protects only some paths of a hostname. Both now say what is known.

## 2.9.3 - 2026-12-24

- Fixed: deleting an entry while a scan was running could leave the database locked, so that every later change failed until a restart. A failed write now always undoes itself.
- Fixed: a backup restored into a new NetMap could link entries to the wrong ones, because entry numbers differ between databases. Links and host names now follow the entry they belong to.
- Fixed: importing a file from another NetMap could overwrite an unrelated entry that had the same number.
- Fixed: an import in replace mode could delete an entry the file does contain, when its row had a problem.
- Fixed: a JSON export in `NETMAP_SEED_FILE` stopped NetMap from starting. It now loads entries, links and host names, all or nothing.
- Fixed: a value of the wrong type sent to the API is refused with an explanation instead of an internal error, and a name can no longer be blanked.
- Fixed: a double click on Save added an entry twice.
- Fixed: saving the entry form overwrote changes made elsewhere since the page was loaded. Only the fields you changed are saved.
- The entry form asks before Esc or a click beside it discards what you typed, and keeps a kind that is not in its list.
- Fixed: while typing a search, a slow earlier answer could replace the newer one; the same for two cards opened quickly.
- Fixed: the open-port scan tested ports written as UDP, such as `3478/udp`, over TCP and reported them as closed. They are left alone now.
- Fixed: when a Proxmox node was offline or did not answer, its VMs and containers were reported as no longer existing, with a Delete button. They are left alone until every node can be read.
- Fixed: a Cloudflare account with more than one page of Access applications could show protected hostnames as open. Every page is read now.
- Docker over TLS: a daemon that hangs up because no client certificate is set is explained as that, not only as a reset connection.
- Fixed: a long entry name made the Network page scroll sideways on a phone.

## 2.9.2 - 2026-12-24

- UniFi: a wired client the controller lists on a switch's uplink port, such as the router seen from a second switch, is no longer reported as "not recorded", and re-deriving links no longer draws a cable that does not exist.

## 2.9.1 - 2026-12-24

- The Open ports scan sweeps several machines side by side instead of one after another, so machines that are off or drop packets no longer add up to minutes. "Max ports per host" still limits what each machine sees; "Concurrent workers" is now the total across all machines, 96 by default (8 machines at 12 ports each).

## 2.9.0 - 2026-12-19

- UniFi source works with UniFi OS (consoles and the self-hosted UniFi OS Server, e.g. port 11443) as well as the standalone Network application: the kind is detected from the URL, UniFi OS signs in at `/api/auth/login` with its CSRF token and reads the Network API under `/proxy/network`. Existing standalone setups need no change.
- A rejected UniFi sign-in that answers HTTP 400 (the standalone application's wrong-password reply) now also says to check the credentials.

## 2.8.0 - 2026-12-19

- New Reports view in the sidebar: daily HTML reports listed by date, newest first, with a status dot and a one-line summary; click one to read it beside the list. Read-only.
- API: `POST /api/reports` uploads a report (`date`, `html`, optional `title`, `status` ok/warn/crit, `summary`) with the API token only; the same date replaces the earlier upload. `GET /api/reports` lists them, `/api/reports/<date>/html` serves one sandboxed (no script, nothing fetched).
- Reports older than `NETMAP_REPORTS_KEEP_DAYS` (default 60) are deleted at the next upload.

## 2.7.0 - 2026-10-21

- An entry counts as down only after a number of failed health checks in a row, 2 by default, so a single blip neither shows "down" on the Overview nor sends a notification. Coming back up stays immediate on the first good answer. Set it under Settings › Sources ("Count an entry as down after", 1-10); 1 restores the old behaviour of acting on the first failure.
- While a failure is being counted, the entry keeps the state it was last known in and its status says so ("failed 1 of 2 checks before it counts as down"); nothing is written to its history until it actually goes down.
- API: `/api/settings/checks` carries and accepts `down_after` next to `tls_warn_days`; either may be sent alone.

## 2.6.7 - 2026-10-05

- With the sidebar collapsed, the page name shows left of the search box; with the sidebar open it is hidden again (the sidebar already says it).
- The "Scanned HH:MM · next in N" line is gone from the header. The sidebar's "checked" line still says when the sources were last scanned, and `next_scan` stays in `/api/discovery/summary` and `/api/overview`.

## 2.6.6 - 2026-10-05

- The sidebar's logo, name and collapse button sit on the same centre line as the search box and header buttons, expanded and collapsed.

## 2.6.5 - 2026-10-05

- With the sidebar collapsed, Overview is centred like the other items again; the room kept for the Customize icon had pushed it to the left.

## 2.6.4 - 2026-10-04

- The Customize overview icon in the sidebar shows only while the Overview is open; on other pages it is gone rather than a button that switches pages.

## 2.6.3 - 2026-10-04

- Customize overview is an icon button at the right of Overview in the sidebar; from any page it opens the Overview with the dialog. With the sidebar collapsed, and on narrow screens without a sidebar, the button under the cards stays the way in.

## 2.6.2 - 2026-10-04

- The Address space legend shows reserved addresses the way the grid draws them: "reserved, in use" (a framed filled cell) and "reserved, unused" (an outline), after the four fills (used, shared, seen, free).

## 2.6.1 - 2026-10-04

- Address space starts at .1 and ends at .254: the network and broadcast addresses (.0, .255) are no longer drawn.
- A reserved address that is also used, shared or seen is drawn as a framed cell (a thin ring in the background colour inside the fill) instead of with a light ring that looked like a glow in dark mode.

## 2.6.0 - 2026-10-04

- Address space on the Overview is a 32 x 8 grid per /24, one cell per address: used, shared, seen (by a source, not in the inventory), reserved (outlined) or free, with a legend, the subnet's zone and its summary. Every cell names its address and state on hover.
- Clicking an address with entries opens Inventory filtered to exactly that address, shown as an "IP" chip that removes the filter. API: `/api/entries?ip=` matches the address exactly.

## 2.5.2 - 2026-10-04

- Every Overview card now uses the card shell from Quick launch: Reachable from outside, Hardware & blast radius, Inventory by category, Changes and Address space have their title inside a panel, their content on the darker shade, and no panel inside the panel. The status strip takes the same corners and padding with its own tint.

## 2.5.1 - 2026-10-04

- Quick launch is drawn as a card: a panel with its title and "N pinned · by name" inside, rows a shade darker than the panel, larger names. New Overview cards use the same shell (CONTRIBUTING.md says how).

## 2.5.0 - 2026-10-04

- Quick links is now Quick launch: pinned services by name in two columns, each a link showing the URL's host name (ip:port when there is no URL, and on hover) and a status dot. Pinned entries with nothing to open open their card.
- Quick launch suggests up to two critical entries with a URL that are not pinned, with a Pin button each.
- Recent changes is now Changes: the change log and status changes (up/down) together, grouped by day ("Today", "Yesterday · Sat, Oct 3"), with a run of changes by one actor to one entry or to entries on one address within two hours folded into one row that opens. Filters: All, Discovered, Edits, State. Six groups, then All changes; if the log or the status changes cannot load, the card says which.

## 2.4.0 - 2026-10-04

- New Overview card, Hardware & blast radius: one tile per physical host that something runs on, with how many entries depend on it (through VMs and containers), how many of those a health check watches, and amber notes when two of the firewall, DNS, proxy and edge sources point at the same host, when three or more critical entries depend on it, or when it is tagged `backup:none`. A Network gear tile shows the Core Network hardware, up out of monitored. API: `GET /api/overview/hardware`.
- Inventory by category shows each category's monitored share: a solid fill for monitored inside a faint fill for the total, and "monitored/total" on each row.
- The default card order is now Reachable from outside, Hardware, Categories, Quick links, Recent changes, Address space. A saved layout keeps its order and gets the new card after Reachable from outside.

## 2.3.0 - 2026-10-04

- The Overview opens with a status strip instead of the big banner: "All clear - nothing needs you" as one row with the numbers when nothing does, otherwise "N things need you" with the queue folded in, tinted by the worst level (red critical, amber to look at, neutral for later).
- Each queue row shows its rank, a type pill (source, down, certificate, exposure, mismatch, conflict, coverage, verify), when it started, an action (Retry scan, Open entry, Accept, Review) and Snooze. The order is the server's, unchanged: a dead source still ranks above what it would have reported.
- Accept marks a hostname with no Access application as open on purpose (it ignores that edge finding, after a confirmation).
- "Set aside" is now Snooze, and snoozed items sit behind an "N snoozed" link in the strip rather than in a card of their own.
- New numbers: "unmonitored" counts entries a health check could probe (hardware, VM, container, service) that have none and no `ha:` expectation; "seen" is now "sightings". `/api/overview` items carry `type` (and `accept` for exposure), and `counts` carries `unmonitored`.

## 2.2.0 - 2026-10-04

- Customize overview: show, hide and reorder the Overview's cards (button at the bottom of the page). The layout is stored on the server, one for the instance; the status and Needs you always show first. API: `GET`/`PUT /api/settings/overview`.
- The header says when the sources were last scanned and when the next automatic scan is due ("Scanned 12:15 · next in 40 min"); `/api/discovery/summary` and `/api/overview` carry `next_scan`.
- The header's Export CSV button is gone (export stays in Settings › Data), and the page name is no longer shown next to the search box: the side rail or the tabs already say which page this is.
- The search placeholder shows the quick-search shortcut for this keyboard (⌘K or Ctrl+K); the rescan button has a spoken name.
- Closing a dialog returns focus to the button that opened it even when the page redrew that button meanwhile.

## 2.1.1 - 2026-10-04

- CI: the Dockhand address for the optional deploy is now the repository secret `DOCKHAND_URL` instead of a variable, so public CI logs no longer print it. If you deploy through Dockhand, add the secret and delete the variable.

## 2.1.0 - 2026-10-04

- Network › Reconciliation shows each source as its product's mark with a status bar under it (green, amber, red, grey while scanning); the name and last answer are in the tooltip, and a source with no mark gets a drawn glyph.
- Open ports now comes after Proxmox VE in the source order.
- Plain dashes instead of em dashes everywhere: interface text, empty-value placeholders, docs and changelog headings (now `## <version> - <date>`).

## 2.0.2 - 2026-10-03

- The MCP endpoint is off unless `NETMAP_MCP_TOKEN` is set: without it the MCP path answers 503 and nothing reaches the MCP server, instead of serving its tools to anyone who knows the path. If you use MCP without a token, set one (README section 10).
- Start-up says "MCP endpoint off - NETMAP_MCP_TOKEN not set"; the Overview no longer warns about it, and Settings › About shows MCP as on or off.
- CONTRIBUTING.md now carries all of the project's ground rules.

## 2.0.1 - 2026-10-03

- Updated the MCP library to 1.28.1.

## 2.0.0 - 2026-10-03

- First public release.
- Inventory of hosts, VMs, containers, services, ports and addresses, edited from a desktop or a phone, with live reachability checks, 30-day uptime, relationships and a topology graph.
- Reconciliation against read-only sources: Docker (socket proxy, TLS or socket), Proxmox VE, OPNsense, Pi-hole, AdGuard Home, UniFi, Home Assistant, Nginx Proxy Manager, Traefik, Cloudflare, NetBox, a DHCP lease file, router ARP over SNMP and an open-port sweep - several instances of each.
- New devices on the network, with Watch for the ones nobody can name yet; notifications through ntfy, Gotify, Telegram or a webhook, at once or as a summary.
- MCP server for AI assistants, Prometheus metrics, JSON backup and restore.
- Images for amd64 and arm64; the app runs as an ordinary user, every source secret is encrypted at rest, and login is required by default.
- A request to a host name that is not in `NETMAP_ALLOWED_HOSTS` now says which name and what to set, instead of a bare "Invalid host header".
