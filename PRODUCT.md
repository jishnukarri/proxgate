# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- **Owner (admin):** runs a two-machine Proxmox homelab. Opens the page most often to check that everything is healthy, then acts on whatever is not.
- **Members:** several people who are each given particular containers or VMs. They see and control only those.

## Product Purpose

Proxmox Gateway replaces day-to-day visits to two separate Proxmox web interfaces, an SSH client and hand-edited proxy settings with one page. Success means the owner can tell within seconds whether anything is down, filling up or overloaded, and can fix it without opening another tool.

## Positioning

It joins what runs at home to how it is reached from outside: each guest is shown with its resource use, its address, its terminal, and the public sites and ports that lead to it.

## Operating Context

- Runs on an external server that reaches the home network over Tailscale. It also writes that server's Nginx site routes and iptables port forwards.
- The two Proxmox VE 9.2 machines are independent, not a cluster. Guest IDs repeat between them, so a guest is identified by machine and ID together.
- Current guests are all LXC containers; VMs must also be supported.
- A home link can become slow or drop. "Could not reach the machine" must never be shown or handled as "the guest is gone".

## Capabilities and Constraints

- Existing functions that must survive: guest discovery, public site routes, TCP/UDP port forwards, manual re-apply.
- Requested: machine and guest CPU, memory and disk use; space left; IP management; power control; terminal access; everything else reasonable from Proxmox (snapshots, backups, storage, tasks, updates, creation).
- Existing Python and Flask code base, Nginx in front, no JavaScript build step.
- Reachable from the public internet, so every account needs a password and an authenticator-app code.
- Permissions are enforced on the server for every request, including terminals. Members never see guests they were not given.
- The Proxmox API tokens have full root rights. They stay on the server and are never sent to a browser.
- Destructive actions name their target and need deliberate confirmation.
- **Planned next, not in the first release:** adding custom domains from the page. It shows the exact DNS record to create, checks that the domain points here, then obtains and renews its certificate. Site routes must be stored so this can be added without a redesign.

## Brand Commitments

- Name: Proxmox Gateway.

## Evidence on Hand

- Live data from both machines through the Proxmox API. No invented metrics; test data is labelled as such.

## Product Principles

1. Health first: problems surface before inventory.
2. Unknown is not down: stale or unreachable data is labelled with its age.
3. Act where you notice: the fix sits next to the problem.
4. The server decides: the interface never stands in for a permission check.
5. Show the whole path: a guest's use, address and public entry points belong together.

## Accessibility & Inclusion

No standard was specified. Working target (assumption): WCAG 2.2 AA, full keyboard use, and status never shown by colour alone.
