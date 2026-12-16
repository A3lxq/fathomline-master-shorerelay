# Case File 4: Shore Relay

Case File 3 ended with a line that keeps proving itself: nobody at
Fathomline ever asked what a service was actually exposing. Shore
Relay is the box where that line stops being about files and starts
being about identity.

Teodor Ibarra starts where every name resolution starts: DNS. The
shoreside name server will hand its entire internal zone to anyone who
asks for it -- a zone transfer with no key, no ACL, no secondary IP
check, just `allow-transfer { any; };` left over from whenever this
box was last touched. The zone itself does most of his reconnaissance
for him: host records for things that were never supposed to be
reachable, and a TXT record that reads less like a DNS record and more
like an apology -- a note describing an internal "File-Check
Validator" that runs as `FATHOMLINE\svc_filecheck` and blindly opens
whatever UNC path shows up in a maintenance ticket, no questions asked.

Finding the ticket queue is the easy part -- it's an anonymous,
writable SMB share, because of course it is. Teodor drops a ticket that
points the validator's own path check at a listener he controls. The
validator does exactly what the leaked note said it would: it connects
out and hands over a live NTLM authentication attempt as
`svc_filecheck`. He relays that authentication straight onto the box's
other, "private" share without ever learning the password at all --
proof the account works, before he even knows what it's allowed to
say. Separately, he captures the same handshake and cracks it offline;
the password turns out to be exactly as tired and unrotated as every
other credential this engagement has produced, and this time it's
enough to actually log in.

From there it's the pattern the whole engagement has been teaching
him: a sudo grant someone handed out for a narrow reason and never
revisited, wide enough to walk straight through. Four boxes in, and
the lesson hasn't changed -- it's just moved one layer further down
the stack each time, from a file share, to a mount option, to the
protocol everything else on the network trusts by default.
