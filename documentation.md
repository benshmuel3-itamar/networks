# general

* this script uses sniffed packets to identify computers on the network.
* it processes the sniffed file once, and then answers queries about the data.

# guessing OS

#### ICMP

* different OSs use different TTL (time to live) for ping packets.
* windows: 128. linux: 64. so we can guess based on that.
* additionally, by default windows and linux send different data, which is also used to determine the OS

# guessing application

#### HTTP

* client side uses "user-agent" to tell us which app it is.
* the server side uses "server"
* we can check if the Raw of the TCP starts with a known HTTP keyword (or  http), and use that to know which packets are HTTP packets.
