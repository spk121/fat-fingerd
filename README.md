# Fat FingerD

Fat FingerD is an implementation of the RFC 1288 finger protocol with native
systemd socket activation and journal logging. It supports D-Bus user lookup
by default, with traditional `getpwnam()` lookup as an option.

[![Full CI Suite](https://github.com/spk121/fat-fingerd/actions/workflows/ci.yml/badge.svg)](https://github.com/spk121/fat-fingerd/actions/workflows/ci.yml)
[![Native Build CI Test](https://github.com/spk121/fat-fingerd/actions/workflows/build-ci.yml/badge.svg)](https://github.com/spk121/fat-fingerd/actions/workflows/build-ci.yml)
[![Docker Container CI Test](https://github.com/spk121/fat-fingerd/actions/workflows/docker-ci.yml/badge.svg)](https://github.com/spk121/fat-fingerd/actions/workflows/docker-ci.yml)

## Features

- RFC 1288 finger protocol support
- systemd socket activation and journal logging
- D-Bus user lookup by default, or POSIX `getpwnam()` lookup
- Privilege dropping and sanitized output
- Docker image and Compose configuration

## Build

On Ubuntu or Debian, install the compiler and systemd development headers, then
build:

```bash
sudo apt-get update
sudo apt-get install -y build-essential libsystemd-dev
make
```

The resulting `fingerd` binary listens on port 79. The Makefile also provides
`make clean` and `make check-deps`.

## Run and query

The daemon can be started directly (it must bind to privileged port 79):

```bash
sudo ./fingerd
```

Example queries from another terminal:

```bash
finger @localhost
finger username@localhost
```

For systemd installation, use `sudo make enable` to install and enable the
socket, then `sudo make start`.

If your distribution already provides `fingerd`, the supplied
`fingerd.service` and `fingerd.socket` may need to be renamed to avoid
conflicting with its units. Rename both with the same base name and update
their references to each other. The Makefile installs and manages the original
unit names, so install and manage renamed units manually instead. The binary
installation path (`/usr/sbin/fingerd`) may also conflict with the distribution
binary, and only one service can listen on port 79 at a time.

## Docker

The recommended container image uses D-Bus lookup. Build and run it with access
to the host system bus and read-only user data:

```bash
docker build -f Dockerfile.dbus -t fingerd .
docker run -d --name fingerd -p 79:79 \
  -v /run/dbus/system_bus_socket:/run/dbus/system_bus_socket:ro \
  -v /var/run/utmp:/var/run/utmp:ro \
  -v /home:/home:ro \
  fingerd
```

Alternatively, start the example Compose service:

```bash
docker compose -f docker-compose.dbus.yml up -d
```

Set `FINGERD_LOOKUP_METHOD=getpwnam` to use traditional POSIX lookup instead.
This method requires mounting `/etc/passwd` read-only into the container:

```bash
docker run -d --name fingerd -p 79:79 \
  -e FINGERD_LOOKUP_METHOD=getpwnam \
  -v /etc/passwd:/etc/passwd:ro \
  -v /var/run/utmp:/var/run/utmp:ro \
  -v /home:/home:ro \
  fingerd
```

## Testing and CI

Build locally with `make clean && make`. To test the container manually, build
and run it using the Docker instructions above, then query it with
`finger @localhost`.

GitHub Actions runs on pushes and pull requests targeting `master` or `main`:

- **Full CI Suite** (`ci.yml`) compiles the program and exercises a Docker
  container with finger queries.
- **Native Build CI Test** (`build-ci.yml`) verifies the native build and
  compiler warnings.
- **Docker Container CI Test** (`docker-ci.yml`) independently builds and
  tests the Docker image.

Workflow results and detailed logs are available from the repository's
[Actions page](https://github.com/spk121/fat-fingerd/actions).
