"""Opens a connection, says nothing, and hangs up. python3 opens_port.py HOST PORT"""

import socket
import sys

socket.create_connection((sys.argv[1], int(sys.argv[2])), 5).close()
