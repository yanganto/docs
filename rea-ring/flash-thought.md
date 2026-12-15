- Method: Use an nRF52840 dongle with Wireshark and the nRF Sniffer firmware to
  capture GATT/ATT traffic between ring and app; the critical step is capturing
  the CONNECT_IND packet to follow the connection.
- Typical findings: Cheap rings (JRing, Colmi R02, AliExpress generics)
  transmit cleartext 20-byte packets over a single custom service like 0x56ff.
  Multiple contributors documented full command tables covering heart rate,
  SpO2, steps, sleep, and time sync.
- Key repos: [saksham2001/Smart-Ring-Protocol](https://sakshambhutani.xyz/projects/20_project/), [tahnok/colmi_r02_client](https://github.com/tahnok/colmi_r02_client), and
  [atc1441/ATC_SR08_Ring](https://github.com/atc1441/ATC_SR08_Ring) provide protocol docs and working Python/Kotlin clients. ⁠
- https://github.com/mitmedialab/LibRing show we can change the display remotely
  on the ring
- https://github.com/dsxksss/smart-ring (Rust project in Simplified Chinese)
