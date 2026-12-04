NetBoX - User Application
Redes de Computadores 2026/2027 - LEIC Alameda
Group: 431
Students: <110516> <Mafalda Dias>
          <115782> <SeyedMohammad Hosseini>

=========================================================================
1. FILES
=========================================================================

  Makefile    - builds the "user" executable in the current directory
  main.c      - program entry point (parses arguments, starts the loop)
  app.c/.h    - user interface: reads keyboard commands, validates them,
                calls the network functions and shows the results
  network.c/.h- sockets: UDP client of the DS, TCP client of the DS,
                peer TCP server and peer TCP client, protocol messages
  readme.txt  - this file

No auxiliary files are needed to run the program.

=========================================================================
2. COMPILING
=========================================================================

  make          builds ./user
  make clean    removes the object files and the executable

=========================================================================
3. RUNNING
=========================================================================

  ./user -m peerport [-n DSIP] [-p DSport]

    -m peerport  (mandatory) TCP port where this User accepts
                 file-transfer requests from other users
    -n DSIP      IP address of the Directory Server
                 (default 193.136.138.142)
    -p DSport    port of the Directory Server (default 59000).
                 The same port number is used for UDP and TCP.

  Example:  ./user -m 58001

To run two Users on the same machine, start each one in a different
directory and with a different peerport.

=========================================================================
4. COMMANDS
=========================================================================

  login UID password       login (or register, if the UID is new)   [UDP]
  logout                   logout the current user                  [UDP]
  unregister               unregister (and logout) the current user [UDP]
  publish filename label   publish a file of the current directory  [UDP]
  remove filename          stop publishing a file                   [UDP]
  list                     list the files known by the DS           [UDP]
  versions filename        list the users publishing a file         [TCP]
  where filename UID       show the IP and port of a publisher      [UDP]
  get filename [UID]       download a file from another user   [TCP, P2P]
  exit                     leave the application (only after logout)

Validation done before anything is sent to the DS:
  UID       exactly 6 digits
  password  exactly 8 letters/digits
  filename  up to 24 chars, "name.ext": name with letters, digits,
            '-' or '_', extension with exactly 3 letters/digits
  label     1 to 20 letters, digits, '-' or '_'
  publish   the file must exist in the current directory and have at
            most 10 000 000 bytes; its real size is sent in Fsize

=========================================================================
5. IMPLEMENTATION NOTES
=========================================================================

Concurrency
  The main loop uses select() to wait, at the same time, for keyboard
  input and for connections on the peer TCP server socket. Every
  incoming peer connection is accepted and served by a child process
  (fork()), so the User keeps accepting commands and other peers while
  a file is being sent. Finished children are reaped automatically
  (SIGCHLD ignored). SIGPIPE is ignored so that a peer that closes the
  connection early cannot terminate the program.

get filename [UID]
  1. VRS (TCP to the DS) obtains the users that publish the file.
  2. For each online publisher (AVL), WHR (UDP to the DS) confirms that
     it is still available and gives its IP and port.
  3. GET (TCP to that peer) downloads the file.
  If a UID is given, only that publisher is used. Otherwise the online
  publishers are tried in order until one transfer succeeds. The user's
  own entry is skipped. No login is needed to download.

  Downloaded files are stored in the "get/" directory (created when
  needed), so a download never overwrites a file this User is sharing.
  The data is first written to "get/filename.part" and only renamed to
  "get/filename" after all Fsize bytes arrive, so an interrupted
  transfer never leaves a truncated file.

Peer server (reply to GET)
  "RGT OK Fsize Fdata\n" if the file exists in the current directory,
  "RGT NOK\n" if it does not, and "RGT ERR\n" for a malformed request
  or an invalid filename (this also rejects paths such as "../x").

Robustness
  - read() and write() are called in loops, so partial reads and
    writes are handled.
  - UDP requests time out after 5 s and are retried up to 3 times.
  - TCP connections (DS and peers) use 5 s send/receive timeouts.
  - Unexpected or malformed replies are reported to the user and the
    interaction is not continued; the program does not terminate.
  - If stdin is closed (Ctrl-D) while logged in, a logout is sent to
    the DS before the program ends.

=========================================================================
6. NOTES
=========================================================================

  - For "get" to work between different machines, the peerport of the
    publishing User must be reachable from the downloading machine
    (same network, or no firewall/NAT blocking that port).
  - Tested against the course DS on the Tecnico network.
