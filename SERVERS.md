# Participating servers

A server on the **signed list** works for every player who has installed the patch, with nothing for the player to do:
the first time they start the game for it, the patch recognises it, makes its folder and starts downloading.

The list is `servers/servers.list.txt` in this repository. The project signs it (`tools/Sign-List.ps1`) and publishes the
result at the address compiled into the patch (`kListUrls` in `acoverlay.c`). Clients look for a newer copy at most once an
hour while playing a server they do not know, and once a day otherwise. A server added today therefore works for new
players at their next launch, and for everyone else within a day.

## Why there is a list at all

The patch lets a server feed records into the game's data loader on the player's machine, a loader that was never written
to resist hostile input. So a server must be **vouched for** before the patch will do that, and the vouching has to be
something a random server cannot grant itself. The signed list is that: the same release key that signs the code signs the
list. Players can still add servers on their own by hand (`overlay\servers.txt`, the old way); that is their choice and
their risk.

## How a server gets on the list

1. Run the server for real players with the data published over **HTTPS** (see [SERVER-GUIDE.md](SERVER-GUIDE.md)).
   The patch refuses any other kind of address from the list.
2. Open an issue or pull request adding one line to `servers/servers.list.txt`:

       host:port  https://where.your.data.lives/path   Your server's name

3. The maintainers check that the manifest verifies and its records load, and that the server is run in good faith
   (not a vehicle for anything else). If so, the next signed list includes it.

A server stays on the list as long as it stays in good faith. Removal is a newer list without it.

## What being on the list does and does not mean

- It means the project vouches for **where the records come from**, nothing about the server's gameplay or staff.
- It gives the server no *intended* way to run code on players' machines: code updates are signed separately and only the
  maintainers can publish them (see [SECURITY.md](SECURITY.md)). Records, though, are read by the game's own data loader,
  which was never written to resist hostile input; that is exactly why admission is deliberate.
- Players who have not got the patch are unaffected and can still play on the server (unless the server requires it).
