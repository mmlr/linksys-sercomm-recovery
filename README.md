# Linksys/Sercomm Recovery Tool
This tool can be used to recover/debrick certain Linksys devices manufactured by
Sercomm. It is at least compatible with the LAPAC1750 (and by extension
LAPAC1200). It may or may not work with other Sercomm built devices. The
firmware flash offset will then probably need to be specified.

# Dependencies
The tool uses [Scapy](https://scapy.net) for cross platform layer 2 sockets
needed by the protocol. It should work on all platforms supported by Scapy but
has only been tested under Linux.

If Scapy is not available, it will fall back to a raw PF\_PACKET socket, which
only works under Linux.

# Usage
Put the device in recovery mode (usually by holding down the reset button while
powering up) and run the recovery tool giving it the firmare file to be flashed:

```
./recovery.py firmware.bin
```

The default network interface will be used to look for a device in recovery mode
and query its product ID. If the firmware file matches the product ID, a
download request is sent to transfer and flash it. The initial step will cause
the bootloader to erase the flash and will take a long time to complete.

The network interface can be overridden by the `--interface` parameter.

# Firmware Offset
The image format contains a header and list of parts with absolute offsets. For
the bootloader to be able to accept the new firmware, these offsets have to be
transposed to where they end up in flash. The default offset is 0x50000 and may
need to be adjusted depending on the model. It can be specified with the
`--flash-offset` parameter.

# Acknowledgements
This tool is inspired by another [sercomm-recovery](https://github.com/danitool/sercomm-recovery)
tool and uses the protocol documentation from [UpSlug2](https://github.com/nslu2-linux/UpSlug2).

The image header format and adjustments are reverse engineered.
