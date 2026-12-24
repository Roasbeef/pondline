#!/bin/sh
#
# Stands in for the Tor sidecar in release-smoke.sh, so that a daemon with
# an onion mailbox can start without touching the Tor network.
#
# It sends the one frame the daemon waits for, which says that it is ready
# and speaks version 1 of the sidecar protocol (tor/internal/codec). A frame
# is a four-byte length and then its bytes. After that it reads requests and
# answers none, so Tor never connects. It exits when its input closes, as
# the real sidecar does.

printf '\000\000\000\002\220\001'
exec cat >/dev/null
