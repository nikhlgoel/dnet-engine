/**
 * What each version changed, in the words of someone using the program. The window shows the newest entry once after an
 * upgrade (a notice on Status), and every entry on the About page, so that an upgrade can be seen and not only
 * believed.
 *
 * Rules for an entry (tests hold them): the newest is first and is the version being run; every item says what a person
 * will notice, not how it was done; and nothing is claimed that was not measured. Where a thing was tested only in a lab,
 * it says so.
 */
export interface ReleaseItem {
  /** A few words: what got better. */
  title: string;
  /** One or two sentences: what that means for the person. */
  body: string;
}

export interface Release {
  version: string;
  /** The day it was built, as YYYY-MM-DD. */
  date: string;
  /** One line that says what this version is about. */
  headline: string;
  items: ReleaseItem[];
}

export const RELEASES: readonly Release[] = [
  {
    version: '0.3.0',
    date: '2026-12-27',
    headline: 'A phone app, codes to add people, and updates from inside the program',
    items: [
      {
        title: 'DNet on your phone',
        body:
          'A new app for Android 10 and later connects to the same server, blocks ads and trackers by name, and has a home-screen switch.',
      },
      {
        title: 'Add someone with a short code',
        body:
          'The server’s owner makes a 16-character code that works once, for ten minutes. A server set up before needs join codes turned on once, from the People page.',
      },
      {
        title: 'Smoother calls and screen sharing',
        body:
          'Video packets are now sent whole, and calls no longer hitch every ten seconds. Measured in the lab. Run the server setup again once so both ends have the fix.',
      },
      {
        title: 'Updates from inside the program',
        body:
          'DNet Engine looks for a newer release, checks that the project signed it, and installs it. It has its own install and uninstall window.',
      },
      {
        title: 'Ads and trackers are blocked',
        body: 'While you are connected, by name. Settings turns it off without reconnecting.',
      },
    ],
  },
  {
    version: '0.2.2',
    date: '2026-12-22',
    headline: 'Steadier connection, numbers you can read, and adding a friend in one step',
    items: [
      {
        title: 'Signing in again no longer locks you out',
        body:
          'If the network asked you to sign in again after your computer slept, DNet could keep saying so after you had. A new ' +
          'connect now looks at the network afresh.',
      },
      {
        title: 'Ending DNet from Task Manager puts your network back',
        body:
          'The icon used to vanish while the old connection stayed on. Ending the program by force now quits completely, unless ' +
          'the kill switch is on.',
      },
      {
        title: 'Ping, and only the networks you have',
        body:
          'The status panel shows a Ping measured through the tunnel, eases its numbers into place and lists only networks that ' +
          'are there. New icons say what each page is.',
      },
      {
        title: 'Add a friend without a terminal',
        body:
          'Paste your friend’s request, choose the key file you log in to your server with and click once. Your friend’s key ' +
          'never leaves their computer.',
      },
      {
        title: 'Better on restrictive networks',
        body:
          'New servers use port 443 and accept a friend’s connection for direct play; peer-to-peer programs work through the ' +
          'tunnel. Not yet tried on a real restrictive network.',
      },
      {
        title: 'A slow moment is no longer taken for a block',
        body:
          'When your line slowed down or was busy, DNet could decide its method had been blocked and switch to a slower one. ' +
          'A connection that still moves data, only slowly, is now left where it is.',
      },
      {
        title: 'The fastest method wins the start',
        body:
          'When you connect, the methods are tried together and DNet now waits a moment for the others before choosing, so the one that carries the most is picked and not just the one that answered first.',
      },
      {
        title: 'Sign-in pages work, and clear themselves',
        body:
          'Open login page now opens the address Windows itself uses for it. And once the network stops asking you to sign in, DNet connects again within a few seconds instead of waiting for its next try. Found on a restricted network; checked by tests, not yet there.',
      },
      {
        title: 'A Notices page for attacks on the network',
        body:
          'On a shared Wi-Fi, DNet now watches which device answers for your router and which devices try your computer’s ports. Notices says so, with the addresses, and nothing is ever sent to those devices. ' +
          'Seen working in the lab with a simulated change; not yet on a real network.',
      },
      {
        title: 'Latency, jitter and loss are filled in',
        body:
          'The Networks list used to say “not measured” for most connections. It now shows the time a check takes through the connection, how much it varies and how many checks got no answer, from the checks DNet already makes every few seconds.',
      },
    ],
  },
  {
    version: '0.2.1',
    date: '2026-12-05',
    headline: 'Read the log yourself',
    items: [
      {
        title: 'Read the log without administrator rights',
        body:
          'Type dnetctl logs to see the end of the service’s own log: what it decided and why. It used to sit in a folder only administrators could open, which made problems hard to look into.',
      },
    ],
  },
  {
    version: '0.2.0',
    date: '2026-12-05',
    headline: 'Remote work, steadier and clearer',
    items: [
      {
        title: 'Remote desktop tools can connect',
        body:
          'Remote desktop tools and video calls were told an address nobody could reach. ' +
          'Their helper servers now answer with the real address, so a direct connection can form. Tested in the lab; try it and say how it went.',
      },
      {
        title: 'No more freezing on unusual lookups',
        body:
          'Programs that asked for something DNet does not serve could hang for about 11 seconds. Those questions are now answered at once.',
      },
      {
        title: 'Your connections go straight through',
        body:
          'On Hysteria 2 and the TCP method, your connections ride the tunnel directly instead of through a tunnel inside a tunnel. ' +
          'On a Wi-Fi where your line gave 35 to 44 Mbit/s the old way gave 3 to 9 and this gives about the same as the line.',
      },
      {
        title: 'Quit completely',
        body:
          'One click turns the connection off, takes the firewall guard out, stops the background service and removes its firewall rule. ' +
          'Your ordinary network is all that is left.',
      },
      {
        title: 'A clearer window and tray',
        body:
          'The tray icon is now a colour orb you can read at a glance, its menu tells you the state and how long you have been connected, ' +
          'and this screen tells you what each upgrade changed.',
      },
    ],
  },
  {
    version: '0.1.0',
    date: '2026-11-15',
    headline: 'The first build',
    items: [
      {
        title: 'The foundation',
        body: 'Three ways to carry your connection, a firewall guard, rules for what goes through, and a window and tray to run it.',
      },
    ],
  },
];

/** `1.2.3` as numbers, or null if it is not one (a malformed value from outside is never trusted as a version). */
export function parseVersion(text: string): [number, number, number] | null {
  const m = /^(\d{1,4})\.(\d{1,4})\.(\d{1,4})(?:[-+][0-9A-Za-z.-]{1,32})?$/.exec(text);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

/** The release entry for `version`, if the notes have one. */
export function releaseFor(version: string): Release | null {
  return RELEASES.find((r) => r.version === version) ?? null;
}
