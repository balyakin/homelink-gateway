# Device records

The live `/etc/homelink/devices.d` directory contains only strict schema-2 `<device-id>.json` records, an empty
`.pairing.lock`, and a `.staging` directory. Do not copy this README into the live directory. Create and modify records
only with `homelinkctl`; manual deletion can reuse an address while conntrack state still exists.
