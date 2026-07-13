# Pairing

Create a root-owned bundle at a new absolute path:

```sh
sudo homelinkctl pair --config /etc/homelink/config.yaml --name "My iPhone" --output /root/homelink-iphone.json
```

Copy it to encrypted user storage with the exact owner and mode:

```sh
install -d -m 0700 "$HOME/.local/share/homelink"
sudo install -o "$(id -un)" -g "$(id -gn)" -m 0600 \
  /root/homelink-iphone.json \
  "$HOME/.local/share/homelink/homelink-iphone.json"
```

Transfer that file through AirDrop or encrypted local removable media and import it into the iOS client. Never transfer
a bundle or PSK through a public messenger, email, or the clipboard. These channels leak the sole long-term device
credential. After a successful import, remove the user copy, root copy, and any Files-app copy:

```sh
rm -- "$HOME/.local/share/homelink/homelink-iphone.json"
sudo rm -- /root/homelink-iphone.json
sudo systemctl kill --signal=HUP homelinkd.service
```

After pairing, run `systemctl kill --signal=HUP homelinkd.service`. If the CLI reports `commit_uncertain`, do not reload:
retain the bundle and run `verify-config` before recovery. Flash/SSD unlink does not guarantee physical erasure, so use
encrypted temporary storage.

Rotate with a new exclusive output path, import the new bundle, and only then reload:

```sh
sudo homelinkctl rotate --config /etc/homelink/config.yaml \
  --device DEVICE_UUID --output /root/homelink-rotated.json
```

The old bundle becomes invalid after the successful reload. Each phone has a separate device ID and PSK; never copy a
bundle between phones.
