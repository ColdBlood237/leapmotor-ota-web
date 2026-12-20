# Leapmotor OTA downloader

A small web app, run on your own computer, that downloads the software update
waiting for your Leapmotor car. Log in with the car owner's account, see the
installed and offered versions, and download the update packages.

It sends no command to the car, does not start an installation, and changes no
setting. Only the pending update is available, and the packages are encrypted
as served by Leapmotor.

This is an unofficial project, not affiliated with Leapmotor.

## Install

Python 3.12 or newer is needed.

```
python -m pip install -r requirements.txt
```

## Run

```
python leapmotor-ota-web.py
```

The page opens at http://127.0.0.1:8765 and is reachable only from your computer.

| Option | Meaning |
| --- | --- |
| `--out FOLDER` | where to save the files (default `leapmotor-ota-<date>`) |
| `--port N` | port to use (default 8765) |
| `--share` | also publish the app on the internet with Tailscale Funnel |
| `--no-browser` | do not open the browser |
| `--cert FILE --key FILE` | use local copies of the app client certificate |

Without `--cert`/`--key`, the app client certificate is downloaded from
[markoceri/leapmotor-certs](https://github.com/markoceri/leapmotor-certs) and
checked against known hashes.

## Sharing with someone else

`--share` needs [Tailscale](https://tailscale.com/) installed and logged in on
your computer. The other person installs nothing: they open the link the app
prints. If Funnel is not enabled on your account yet, the app shows the link to
enable it and waits.

- **The link is public and has no access code.** Anyone who has it can open the
  login page. Each visitor has a separate session and sees only their own cars.
- **Visitors trust you with their login.** Their password passes through your
  computer on its way to the Leapmotor cloud. The app does not save it.
- **Files are saved on your computer**, and visitors can then save them to their
  own device.

Press Ctrl+C to stop; this also turns the public link off.

While someone is logged in, their account's certificate and private key are kept
in a temporary folder. They are deleted on logout and on Ctrl+C. If the app is
killed or its window is closed, they stay there until the app is next started on
the same port.

## Output

One folder per car, named `<model>_<installed>-to-<offered>_<last 4 of VIN>`:

- `*.encrypt`: the update packages
- `manifest.json`: the downloaded files with their sizes and hashes
- `update-info.json`: versions, packages and release notes

Do not publish `update-info.json`: it contains signed download links that stay
valid for months.
