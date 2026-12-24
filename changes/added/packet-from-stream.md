- `clearance packet --stream <id>` makes an evidence packet from a mirrored stream, after verifying it, up to the head
  read at the start. The packet names the stream and the sender's log in `header.chain.stream`. Unknown, anchored,
  diverged and failing streams are refused. ([docs/packet.md](docs/packet.md#a-packet-of-a-mirrored-stream))
  `clearance verify` of such a packet exits 2 when a carried record comes after the sender's last checkpoint.
