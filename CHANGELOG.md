# Changelog

What changed, for someone who uses the program. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-12-27

### Add someone to your server in one step

- Connected to your server, press "Add someone". A QR code and a link appear: scan the code with the phone app, or send the link and paste it on the other computer. Nothing has to be asked for first, and it works from a phone to a phone, a computer to a computer, and between the two.
- Whoever holds that code or link can use the server until you remove them, so give it only to that person.
- A server now knows who its owner is: the device that set it up. The owner sees everyone on it, can remove them, and can let someone else add people too.
- A server set up before this needs adding people turned on once (from the People page, using your server login). No new port has to be opened.
- The longer request-and-invite screens are gone.

### DNet for Android

- A new phone app, called DNet, for Android 10 and later: add your server by QR code or by pasting its link.
- Ads and trackers are blocked by name in every app, at three levels. Browsers can also have adverts inside pages removed, if you install the phone's own certificate. Adverts inside apps, the YouTube app included, cannot be removed that way.
- Choose which apps go through the server, directly or through a second connection. A quick-settings tile turns DNet on and off.
- While DNet is on and the server cannot be reached, traffic waits instead of going around it. DNet starts again after an update or a restart if it was on.
- Home has a short on and off switch, and fits the screen without a scroll bar down to very small phones.
- The notification shows the speed now, what the session has used, and its peak and average speed, with Disconnect and a five-minute Pause. During a pause traffic goes directly, the time left counts down, and DNet turns itself back on.
- A home-screen widget: how DNet is, what has gone through it today, and the same switch.
- The response time is now the time to fetch a tiny page through the server, asked for plainly. It was timed with a secure request before and read two to four times higher than the real delay. It is measured again a few seconds after connecting and every twenty seconds while the screen is on.
- Turning DNet off or pausing it from the lock screen asks you to unlock first. A problem report has addresses and site names blanked. DNet now comes back after a restart even if the phone is unlocked much later. Many more bank, sign-in and government sites are never opened by the in-page advert remover, and a page with very many frames can no longer use up the phone's memory.

### Smoother calls, screen sharing and remote control

- Video and screen-share packets are sent through the connection whole instead of in two halves. In tests on a network losing some packets, shared-screen video lost half as much as before, the same as without DNet.
- Calls and shared screens no longer hitch every ten seconds. In the same tests the slowest video packets took as long as without DNet, instead of more than twice as long.
- DNet now prefers the connection method that copes with lost packets without freezing sound, and uses the other only when it is far faster or nothing else works.
- Both ends of the connection need the fix. Run the server setup again once to bring an existing server up to date.

### Connecting and staying connected

- When the connection stops working, DNet Engine now tries another method or server, as it was meant to. It used to stop and report that there was no network.
- DNet Engine no longer says **Connected** while nothing is getting through. One of its connection methods cannot be tried in advance and was shown as connected for up to a minute against a server that was not answering.
- Apps that were already open when you connect are moved into the tunnel again. DNet Engine could report "connected" a moment too early and miss them.
- Moving to another Wi-Fi network no longer records a false notice that a different device is handing out addresses.

### Ads and trackers

- DNet Engine now blocks ads, pop-ups, trackers and known malware sites while you are connected. It works by name, so it cannot remove an advert that comes from the same place as the page or video itself.
- **Settings → Block ads and trackers** turns it off and on without reconnecting. It is on to begin with.
- The lists (about 11 MB) are downloaded every three days from HaGeZi's DNS Blocklists. A site you have told DNet to send through the tunnel is never blocked.

### Updates from inside the program

- DNet Engine now updates itself. It looks for a newer release on GitHub, downloads it and checks that it is signed with the project's key. If you are not connected, it is installed as the app opens and the app comes back by itself; otherwise it installs when you choose **Restart to update** (the connection drops while it does). **Settings → Check for updates automatically** turns the looking off. Version 0.2.2 cannot do this, so update from it by hand once.

### Setup

- On a network that happens to use the same address range as DNet's own tunnel, DNet now picks another instead of failing to get through.
- If the file holding your saved servers is damaged (a power cut, a disk fault), DNet now uses its last good copy and keeps working.
- A server set up by DNet now always starts its tunnel again if it stops, and fits downloads to the tunnel so they do not stall. Run the server setup again to bring an existing server up to date.
- Installing, updating and removing have their own window, which looks like the rest of the program. The download is now `DNetEngine-Setup-<version>.exe`; the plain installer is still published for winget and scripts.
- You choose at install time whether it starts when you sign in, gets a desktop shortcut and opens when it is done.
- Uninstalling from Windows' settings asks, with the box unticked, whether to delete your saved servers and keys too.

### The window

- The bar at the bottom shows new icons only; the page you are on opens into its name.
- A routing rule can now be for one program, not only for a site or an address. Program rules are best effort.
- The first screen fits the window at any size instead of scrolling like a web page, and the bar for moving between screens now floats at the bottom.
- A new look behind everything: a tunnel mouth engraved in stone, after the logo.
- Lists, tick boxes, the progress bar, scroll bars and tooltips are the app's own instead of the system's, and a browser's right-click menu and shortcuts (reload, print, save) are gone. Right-click still works in text boxes and on selected text.
- In Windows high-contrast mode, switches show whether they are on and the service dot shows again.
- Ping, jitter and loss update every second and show what the connection is doing now. The ping used to be the middle of the last minute, so a change took about half a minute to appear.
- The network card and the line under the button now show the same ping. The card used to time a small download every five seconds, which read several times higher.
- No more false "a device tried several ports" warnings naming addresses on the internet: late replies to this computer's own connections are no longer counted.
- The window opens in the middle of the screen. On a small or zoomed screen its bottom could be hidden under the taskbar.
- **Retry on a blocked network now tries again.** It used to switch DNet Engine off.
- If the background service stops, the window says so and offers **Start**. It no longer keeps showing "Connected".
- If the kill switch is why nothing gets through, the status page says so first and offers **Unblock my internet**.
- **Copy a problem report** shows what it gathered (addresses, names and keys removed) and sends nothing by itself. There are also buttons for help and for looking for a newer version.
- A friend with an invite has their own choice on the first screen.
- The setup guide and the invite pages keep your place when you look at another page.
- Activity shows when things happened, not when the window was opened, and no longer lists them twice.
- Settings has **Start when I sign in** and **Quit completely**.
- A Windows notice says when the connection is lost and when it is back. "Never" in the notice setting silences it too.

### The service

- A crash now ends the service so that Windows restarts it and the network is put back, and it is written in the log.
- Another account on the same PC can no longer take up all the connections to the service.
- Uninstalling releases the kill switch even if the service was already gone.
- Running the server setup again now restarts server programs that are out of date.
- A server set up from this version keeps its second tunnel program in a much smaller box: two network rights, one device and a system it cannot write to.

### Installing and releasing

- Installing over an older version no longer offers to remove it first, so your saved servers are not at risk.
- A silent or winget upgrade brings the icon back.
- Installing or removing while the program is open no longer stops halfway when it is run by the system account, as management tools run it.
- The licences of every library built into the programs are installed with them, and both changes to the bundled network program are named.
- A release is built only after the tests pass, is signed in a job that compiles no outside code, and is test-installed over the previous version.

## [0.2.2] - 2026-12-22

**The first release, published as a pre-release.** Everything below is in the repository and tested there, in a simulated
hostile network, a Windows lab and, where it says so, a clean Windows machine; it has been run on the author's own computers
and servers, but not across a test matrix of real networks.

### Loss and poor spells that mean something

The window's **Loss** and **Stability** used to read 0 however the connection felt, because they measured only the first step of the path (your router or phone), once every ten seconds. While you are connected, DNet Engine now sends one tiny packet a second through the tunnel to a public STUN server (Cloudflare's, then Google's if that one does not answer) and counts the answers: the Loss number is the share of those lost in the last minute, and a poor spell is counted when about 5% or more are lost. Each packet is 20 bytes with a random number in it and nothing about you or your computer, so the server learns only the address your connection leaves from, as it would from any program you use. Until ten packets have been sent, and with an older service, Loss shows the old figure and says it is for this network and not through the tunnel. `dnetctl stats` shows the same two lines. One packet a second sees steady loss, not one lost frame.

### No false alarm about your own server

The Notices page no longer says "a device on this network tried several ports on this computer" when the address is one of your own servers. After the connection was dropped and made again a few times in a minute, the server's last packets arrived at ports that were already closed, Windows refused them, and the notice counted them as someone trying doors. Packets from the servers you have set up are now left out of that count; anything from any other address is still noticed.

### Remote desktop and games: the picture no longer freezes in bursts

- **A remote-desktop session connected through DNet but the picture froze and caught up.** The tunnel kept room for only 64 packets per connection and silently dropped the rest of a burst. A video keyframe is 100 to 300 packets sent at once, so most of each one was lost on its way out of the computer that is sharing its screen. The room is now 512 packets. Measured before the change: bursts of 100 packets lost 23 % and bursts of 200 lost 51 % going up, with 0 % loss for bursts of 64 or fewer. **Both computers need the new installer** (the sharing computer is the one that matters most). Not yet re-measured on the real path.

### Remote tools that find each other by hole punching work through the tunnel again

- **A remote-desktop tool failed with "-6024" and "-6023" while DNet was on.** It sends everything from one network port: its name-server requests, its connection attempts to the other computer, and attempts to that computer's home-network addresses. The tunnel keeps one connection per port, and a single packet for a home-network address (`192.168.x.x`, `10.x.x.x`, `172.16-31.x.x`) ended it, so the answer to the next request was lost. Those addresses are now kept off the tunnel altogether, as the "private ranges stay local" rule always said. The same goes for `100.64.x.x`, the range phone networks and some hotspots use. **Needs the new installer on both computers.** Measured by hand first (one port, one request every 0.4 s, one packet per round to a private address: 0 of 6 answers before the change); not yet seen with a real remote-desktop program after it.

### Notices about attacks on the network: someone answering for your router

- **A Notices page** with a bell in the top bar, and `dnetctl signals`, for what DNet Engine notices that looks like someone on
  the network trying something with your computer: what it was, how serious, when, how many times, and the details (an address,
  say) to keep or to hand to someone. It says plainly that nothing is ever sent to the other device: DNet Engine
  never answers or acts against another device.
- **The first thing it notices: another device answering for your router.** The usual public Wi-Fi attack. DNet Engine reads
  your computer's own table of which hardware address answers for the router (it sends nothing) and, if that changes, says so
  with both addresses: a Warning for one change, Critical when two devices keep taking turns. A replaced router also looks like
  a change, which is why one change is only a Warning. It cannot see an attacker who copies the router's address exactly, or a
  fake access point with the same name. Seen working in the lab with a simulated change; not yet on a real network.
- **And a device trying your computer's ports.** Your firewall already refuses these; DNet Engine listens to the firewall's own
  account of what it refused and, when one device has tried ten different ports in a minute (or a few of the ports used for remote
  access and file sharing), says so, with the address, the ports, and that every attempt was refused. Nothing is sent back to
  that device. A flood of attempts can hide a scan, and an address can be forged, so it says what was seen and not who. Seen
  working in the lab; not yet on a real network.
- **A Windows pop-up for notices that matter.** The tray program shows a notice as a Windows notification when it is serious
  enough (Settings: never, only serious ones, looks like an attempt and serious (the default), or anything unusual), at most
  one every 30 seconds and the same kind not again for ten minutes unless it is worse. It always says nothing was sent to the
  other device. Not yet seen on screen: it needs the installed build.
- **And a change of the device handing out addresses** on the same Wi-Fi, as a Notice. The weakest of the three: a failover
  pair looks the same, and it cannot see a rogue server that answered first.

### Fixes after a week of real use

- **"Sign in to this network first" no longer sticks.** If the network wanted a login again after your computer slept or hibernated, DNet
  Engine remembered that and refused every new connect, even after you had signed in and the network worked in your browser. A new
  connect now reads the network afresh before it decides anything.
- **Ending DNet Engine from Task Manager now puts your network back.** The tray icon used to vanish while the old connection stayed
  on, and reopening showed it still connected. Now ending the program by force is treated as "Quit completely": the connection
  goes off and your ordinary network is back, and opening the program starts it again. It does not do this while the kill switch is on,
  or when you log off.
- **The status panel shows only networks that are there**, adds a **Ping** figure measured through the tunnel (what a game or a call feels),
  and its numbers ease into place instead of jumping. **New icons** say what each page is (a cog for Settings, a shield for Status,
  a clock for Activity, a server for Servers, a fork for Rules). The "Check for updates" button is gone from this build, because
  it could only say it was not available.

### Adding a friend takes one step, not ten

- **"Add a friend's device" no longer needs a terminal.** Paste your friend's request, choose the key file you log in to your server with, and click one button: DNet Engine logs in to your server over `ssh` (the one on your computer), adds your friend, and gives you the invite to send back, after the one Windows approval it always asked. Your friend's key still never leaves their computer, and yours never leaves yours. The old way, with the commands to paste yourself, is still there under "I would rather do it by hand". Tested against a real server.

### Remote tools on a restrictive network

- **New servers listen on port 443** (TCP and UDP), the one port a network that allows only web traffic lets out; they used to use
  8443 and 44443, which such a network blocks. Existing servers keep their old ports and now also answer on 443.
- **The server's exit now accepts a stranger's packet** for the ports a connection uses (a "full cone" exit), which is what lets a
  friend on a strict mobile network reach you for a direct link. Turn off with `open_exit` in the server plan.
- **The server setup checks itself before it hands you the result:** it confirms that each carrier is listening where the result says, that the friend-reachable exit is open, and that the site the TCP method imitates answers from the server, and stops with a plain message if not. New servers imitate a large, well-known site by default.
### Sign-in pages: the right address, and no waiting after you have signed in

- **"Open login page" now opens the address Windows itself uses** (`www.msftconnecttest.com/redirect`), which a sign-in page of the
  network answers; it used to open the probe's own file, which on a network that is already open shows only "Microsoft Connect Test".
- **The window stops saying "Sign in to this network first" as soon as the network stops asking.** While the connection waits for a
  sign-in, DNet Engine asks the network every five seconds and connects again the moment it is open, instead of at the next
  retry (up to five minutes later).
- **A network that only moves the test page** (to https, or between `www.` and the bare name) **is no longer taken for a sign-in page.**
  Found on a restricted network; checked by tests, not yet on that network.

### A steadier connection, and numbers you can read

- **A slow moment is no longer taken for a block.** When the line slowed down or was busy with a download, the check could
  decide the method had been blocked and switch to a slower one. A connection that still moves data, only slowly, now stays.
- **The fastest method wins the start.** The methods are tried together, and after the first one answers the others get
  a moment (1.5 s) before the one that carried the most is chosen. The rate is that of a small transfer, so it ranks the methods
  and does not predict a download.
- **Latency, jitter and loss are filled in.** The Networks list said "not measured" for most connections; it now shows
  the time a check takes through the connection, how much it varies and how many checks got no answer, from the checks that were
  already being made. Seen in the lab on one connection (70 ms, 17 ms, 0 % loss); not yet on a real network.

### Read the log yourself

- **`dnetctl logs`** shows the end of the service's own log (what it decided and why) to you, the signed-in person, without
  administrator rights. `--lines N` for how many. It is the lasting answer to a log nobody could open.

### A clearer window, tray and upgrades

- **The version is shown, and an upgrade tells you what it changed.** The window's header shows the version, About lists what
  each version changed, and the first time you open a new version a notice says so and links to the notes.
- **The tray icon is now a colour orb you can read at a glance:** green when connected, amber and slower, red when it
  failed, a hollow ring when off, a slashed grey orb when the background service is not running, and a swelling orb while it
  connects. Its menu now shows the version, the state and its details (how it is carried, which server, for how long), with
  clearer exits: *Close (stay connected)* and *Quit completely (back to my normal network)*. The Start-menu shortcut is
  now *Quit DNet Engine completely*.
- **The status pill at the top right** said "Live · updated 0 s ago", a counter that could only read 0 or 1. It now says
  "Service running", and shows seconds only when updates have actually stopped.

### Peer-to-peer programs and remote desktop

- **Programs that connect two computers directly (remote-desktop tools,
  Tailscale; video calls; games) were told an address nobody could reach**, so they reported that they could not make a
  peer-to-peer connection. The names they use to find out their own address (any `stun` or `turn` server, and the
  domains of those programs) are now looked up through the tunnel and answered with their real address. Measured in the
  lab on both methods: one local port shows one public port to every server; a computer using DNet Engine and an ordinary
  one reach each other directly, and so do two computers using the same server, with the kill switch on or off, with no
  packet lost at the low rate tried. **Not yet shown with the programs themselves or at high speed**, a program that uses
  a name outside that rule is not helped, and Windows' own Remote Desktop still cannot cross two networks (use Tailscale
  or ZeroTier alongside).
- **Steadier delay on the TCP method while something downloads.** A new server asks for BBR congestion control (an
  existing server can be given it by hand): the delay of a small packet during a download dropped from about 250 ms to
  about 150 ms in the lab, the same as Hysteria 2. Idle, the connection adds about 30 ms over your own line and stayed
  steady for a 150-second test without a pause longer than 0.4 s. A download that fills your line still adds delay on
  both methods.
- **Fixed: some programs froze ("not responding") for 11 to 12 seconds whenever they asked for an address type or name
  DNet Engine does not serve** (an IPv6 address, a text record, a name it blocks on purpose, and so on): the program was
  being told "refused", and Windows waits and retries. Those questions are now answered "there is none" at once, and
  the lookups for those names are asked of a plain resolver through the tunnel, which also made the first one
  after connecting fast. Measured in the lab on both methods: every lookup 2 to 340 ms (it was 11 to 12 s). **Both
  computers need the new build.** Whether two people on the same server now get a direct connection was not yet retried.

### A cleaner exit

- **A full quit now also removes the tunnel library's Windows Firewall rule** (it stayed behind before). The program
  makes it again the next time it runs, and connecting after a quit was checked to still work.

### Faster downloads on Hysteria 2

- **Hysteria 2 now carries your connections directly**, like the TCP method does since the last change, instead of
  through a tunnel inside its tunnel. On an upstairs Wi-Fi that gives 35 to 44 Mbit/s by itself, the old way gave 3 to 9
  through the tunnel and the new way gave 49 to 59 (measured the same hour). It needs a login of your own on the server,
  which the server now makes for each device: a server and devices set up earlier keep working the old way until the
  server is updated and the device is given its own login (ask the owner for a fresh invite).
- **The kill switch now works with the new direct connections.** It had refused them ("it has no control port").

### Added

- **Quit completely.** The tray menu has *Quit and use my normal network*: it turns the connection off, takes the
  firewall guard out, stops the background service and checks that none of its programs is still running, in about two
  seconds, so the network is exactly what it is without DNet Engine. *Close the tray (the connection stays on)* is the old
  behaviour, now named for what it does. The same is `dnet-tray.exe --quit`, a Start-menu shortcut, and `dnetctl quit`.
  Opening DNet Engine again starts the service again, with no administrator prompt.

### Fixed

- **A tunnel over the TCP method no longer collapses under normal use.** On a phone tether the tunnel used to die
  about 30 seconds after it came up (all of the computer's traffic sat in one connection that carried other
  connections). Now ordinary connections travel as streams of their own, with a login for each device on the server.
  On the same tether, same hour: before, 0 to 11 Mbit/s and large downloads were reset; after, about 28 Mbit/s for one
  download and 32 for four at once, which is what the phone's line to that server can carry at that time. Removing a
  device from a server also removes its login. Servers and devices set up before keep working as they did, until
  the server is updated and the device is given its own login.
- **A connection attempt that finds nothing is tried once more** before the program falls back to a method it cannot
  test ahead of time.

### Changed

- **The window reads like a person wrote it.** A failure now says "Can't reach your server" or "Sign in to this
  network first", with the reasons and what to try behind one arrow. While the service is still retrying, the switch
  stays on and can be turned off.
- **A new bottom bar**: Activity, Status and Settings always in view; Servers and Rules fold out when you point at it
  (or stay open if you ask in Settings). The top bar lost its duplicate name and its line.
- **The picture follows the line.** Its pace, brightness and steadiness come from the measured delay, loss and
  jitter, and it slows when the reading goes stale.
- **Activity and Rules have filters.** Activity shows 20 at a time and can be paused; a rule that cannot work is
  explained next to the field before anything is sent.
- **Settings**: About is an icon beside the title; opening animation, solid surfaces and keep-the-bar-open are
  switches. The icon has a black core in its light and a lit patch of floor.

### Added

- **The service (`dnetd`).** Connects through three connection methods, chooses between them by measuring,
  watches the server's health, recovers when a method is blocked, and puts the machine's routes and name
  servers back when it stops or after a crash. It has no "send it direct" fallback.
- **Following the network.** Moves the connection to another network when the one in use changes, and says
  why. Working for one of the three methods; not yet proven on two real networks.
- **The command line (`dnetctl`).** Status, connect and disconnect, events, networks, counts, every part of
  the connection with its state and reason, your own servers, rules, and signed updates from a file.
- **The tray icon and window.** Status, servers, rules, activity, settings, a first-run notice and an About
  page, with accessibility checks.
- **A guide that makes your own server** on Oracle Cloud's free tier or any Ubuntu or Debian server. It
  never asks for a cloud password or key.
- **Sharing a server.** A friend's device joins your server with a key of its own; no key is ever sent.
- **Destination rules**, and blocking programs' own encrypted name lookups so those rules apply to them.
- **Noticing a sign-in page** (a captive portal) in the way, and saying so instead of blaming the server.
- **An optional kill switch**, off by default: firewall rules that keep traffic inside the tunnel, survive a
  crash or a restart of the service, and can be taken out from the window, from `dnetctl guard-release`, or
  with `dnetd release-guard` when the service is not answering. Checked in a lab virtual machine only. One
  connection method (AmneziaWG) cannot be covered yet and is refused while the switch is on.
- **Changes that redirect traffic wait for your approval** in an elevated window: a new server, a rule that
  goes around the tunnel, an imported update.
- **Signed updates to the connection methods.** Built and tested; switched off until the publisher's keys
  exist.
- **A Windows installer**, signed with the project's own key (Windows shows "unknown publisher"), with a
  build attestation. About 15 MB.

- **A log file for the service**, in `%ProgramData%\DNet Engine\logs` (readable only by administrators and the system,
  about 4 MB at most). It records what the service did and why, and each request it refused. It holds no password or
  key, and never where you go on the network (the service does not know that).
- **Helper tools.** `testing/server-lab/Add-Friend.ps1` adds a friend's device to your server from the request their
  window makes, lists the devices, and takes one off again.

### Changed

- **A new icon: the tunnel.** Arches receding to a doorway, polished from the concept you chose. It is the program's icon,
  the website's, the logo in the window, and the tray icon. The doorway shows the state by shape as well as colour: empty
  (not connected), filling and draining (finding a way through), lit (connected), half lit (slow), lit with a gap through
  it (failed), crossed (the service did not answer).
- **The window and the tray feel alive, and only when something is happening.** An opening that draws the tunnel in and
  opens it outward (skippable, and not made at all if you ask your computer for less motion); the logo and the tray icon
  breathe while the connection is being found, and are still otherwise; a ring leaves the core when the state changes;
  new words and new pages rise into place.

### Fixed

- **The service and `dnetctl` start on a Windows that has never had the Visual C++ runtime installed.** Built the
  default way they needed a library Windows does not include, so on such a computer the service would not have started.
  They now carry it, and the release build refuses a program that does not.
- **A server made by the setup guide now starts, and the program can connect to it over Hysteria 2 and REALITY.**
  Found by running the real setup script in a lab: the server's main service was not allowed to read the machine's
  routes and stopped at start, and the program waited for a log line that a quiet connection never prints, so only
  the AmneziaWG method could connect. Both are fixed.
- **Websites by name now load through a server made by the setup guide.** Found on the first real server: the
  connection carried only requests to numeric addresses, because the program had no way to turn a name into an address
  through the tunnel. It does now, and the server's firewall no longer blocks the machine's own name server.
- **The kill switch no longer opens for a moment when the connection's program restarts.** Found on the first real
  server by watching what leaves the network card: every time the connection's program stopped (a crash and its
  restart, say), the program took the kill switch out of the firewall with the tunnel, and for a second or so new
  connections went straight out of your network card until the restart put it back. The kill switch now stays in
  through restarts and failures, as it always claimed, and comes out only when you disconnect or turn it off.
- **Connections that were open before you connected no longer keep going out of your network card.** Found on the first
  real server: a connection already open (a kept-alive web page, say) kept reporting your own address through the
  connect, after the tunnel's program was stopped, and after the disconnect, and the kill switch could not stop it.
  The program now ends such IPv4 TCP connections when the tunnel comes up (sending nothing to the other end) and the
  program that held one reconnects through the tunnel. IPv6 TCP and connections that are not TCP are still not covered.
- `dnetctl endpoints` shows each server's id, which the commands that remove, enable and disable a server need.
- A new connection is no longer announced as "the network connection changed ... will not survive the move" when nothing
  had moved.

### Known limits

- The kill switch is not a guarantee: see above, and the [README](README.md#limits).
- Rules by program are best-effort and not connected to the service yet.
- Every method is treated as one that drops open transfers when the network changes, until a recorded
  measurement says otherwise.
- While connected, Windows still sends name lookups to the physical network's resolver as well as the tunnel's, so that
  network can see the names you look up; the kill switch does not stop this. See the README.
- IPv6 TCP connections and connections that are not TCP (QUIC, calls, games) that were open before you connected keep
  going out of your network card until they stop of their own accord.
- Networks that give only IPv6 are not supported.
- Windows 10 version 1809 or later, 64-bit (x64) only.

### Security

- Dependencies are checked for known vulnerabilities and for licences the project may combine with; the
  bundled network programs are built from pinned source and checked.
- To report a security problem, see [`SECURITY.md`](SECURITY.md).
