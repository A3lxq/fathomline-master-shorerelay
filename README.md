# Fathomline -- Shore Relay

![banner](banner.jpeg)

**Difficulty: Master tier.** The fourth of eight tiers in
**Fathomline**, a network-protocol-exploitation game -- a separate
ladder from [The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, telling one escalating security engagement against a regional
ferry/cargo shipping operator whose shoreside IT network and ships'
own operational-technology network were never properly segmented.
Each Fathomline tier is self-contained -- there's nothing to carry
forward from the earlier boxes in this ladder.

This box: an authoritative DNS server that will hand its entire
internal zone to anyone who asks (`allow-transfer { any; };`, no key,
no ACL); an internal "File-Check Validator" that blindly opens
whatever UNC path shows up in a maintenance ticket, forcing a real
NTLM authentication attempt as its service account; a genuine live
NTLM relay of that authentication onto a second share (no password
ever learned); and a genuine offline crack of the same captured
NetNTLMv2 response (the account's password turns out to be exactly as
weak and unrotated as the rest of this engagement), which unlocks an
SSH foothold and a `sudo`/GTFOBins (`tar`) path to root. 10 real
flags, no decoys.

> "The validator doesn't trust anything about the path you give it --
> not the host, not whether it's one of ours. It just authenticates
> and goes." — see [`STORY.md`](STORY.md) for the full case file.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/entrypoint.sh`, the per-team
`CTF_SECRET`/HMAC flag scheme) which the orchestrator pulls in as a git
submodule under its own `boxes-src/fathomline-master-shorerelay/`.

To build and run it standalone for testing:
```bash
cd docker
docker build -t ctf-boxes/fathomline-master-shorerelay:latest -f Dockerfile ..
docker run -d -e CTF_SECRET=<any-string> \
    -p 53:53/udp -p 53:53/tcp -p 445:445 -p 139:139 -p 22:22 \
    ctf-boxes/fathomline-master-shorerelay:latest
```

**Design note -- forced auth instead of literal LLMNR/NBT-NS
poisoning, disclosed up front**: this tier's brief was LLMNR/NBT-NS
NTLM relay. Literal broadcast-based LLMNR/NBT-NS poisoning needs
multicast reachability between the box and whoever's listening for it,
which doesn't survive this box's network boundary either way -- not
across a shared, multi-tenant Docker platform's per-team container
networking, and not across the QEMU user-mode NAT this VM is
automatically verified through. Both builds substitute a different,
equally real trigger for the *exact same* exploitable primitive:
forced authentication via a UNC path a player controls (the File-Check
Validator's ticket queue), which only needs a plain outbound TCP
connection -- the same underlying bug class as PetitPotam/UNC-path
coercion attacks, and the same end state LLMNR/NBT-NS poisoning
produces (a captured, live NTLM authentication attempt you can relay
or crack). Unlike some earlier boxes in this series, this is **not** a
Docker-vs-VM difference -- both builds use the identical forced-auth
chain. `vm/scripts/verify.sh` and `vm/scripts/attacker-start-relay.sh`
run a genuine `ntlmrelayx` (impacket) listener and perform a real live
relay (onto the box's `svc-private` share, no password ever learned)
*and* a real offline `hashcat` dictionary crack of the same captured
NetNTLMv2 response -- both techniques are fully implemented and
automatically verified, not simulated.

## Flag format

`HLC{xxxxxxxxxx}` -- submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- Some things in this box are honeypots -- red herrings that cost you time,
  not flags. Nothing shaped like a flag is fake.
- Don't attack this box over a shared or public network.

## More

- [`STORY.md`](STORY.md) -- the in-universe case file
- [`vm/README.md`](vm/README.md) -- native VM/OVA build details
