from ipaddress import IPv4Address
from sys import stderr
from threading import Thread

from penprox import *

set_logger(stderr, LogLevel.DEBUG)

hop1 = SocketNode(("TCP", IPv4Address("127.0.0.1"), 1080)) >> \
SOCKS5Node() >> \
SOCKS5Node((IPv4Address("127.0.0.1"), 1081)) >> \
SocketNode()

hop2 = SocketNode(("TCP", IPv4Address("127.0.0.1"), 1081)) >> \
SOCKS5Node() >> \
DNSNode() >> \
SocketNode()

thread1 = Thread(target=hop1.spawn)
thread2 = Thread(target=hop2.spawn)

thread1.start()
thread2.start()

thread1.join()
thread2.join()
