# Fat FingerD

It is another implementation of RFC 1288 finger protocol. I made it because most existing implementations are not systemd-native. GPL3+

This is one of the projects in my Lo-Fi Web Metaproject.

## CI Status

![Build](https://github.com/spk121/fat-fingerd/workflows/Full%20CI%20Suite/badge.svg)

## Features

- **Systemd-native**: Full systemd integration with socket activation and journal logging
- **Dual-mode user lookup**: D-Bus API (default) or traditional getpwnam()
- **Container-friendly**: D-Bus mode eliminates need for /etc/passwd in containers
- **Security-focused**: Drop privileges, validate paths, sanitize output
- **RFC 1288 compliant**: Implements the standard finger protocol
- **CI/CD Ready**: Automated testing with GitHub Actions

## Building

```bash
make
```

Requires: libsystemd-dev, build-essential

## Running

```bash
./fingerd
```

The server listens on port 79 (finger protocol standard).

## Docker Deployment

### With D-Bus (Recommended - more secure):
```bash
docker-compose -f docker-compose.dbus.yml up -d
```

### With traditional getpwnam():
```bash
docker run -d --name fingerd -p 79:79 \
  -e FINGERD_LOOKUP_METHOD=getpwnam \
  -v /etc/passwd:/etc/passwd:ro \
  -v /var/run/utmp:/var/run/utmp:ro \
  -v /home:/home:ro \
  fingerd
```

## User Lookup Methods

- **D-Bus (DEFAULT)**: Queries systemd1 service, no /etc/passwd needed
- **getpwnam()**: Traditional POSIX lookup, requires /etc/passwd

Set `FINGERD_LOOKUP_METHOD=getpwnam` environment variable to switch methods.

For detailed information, see [DOCKER_SETUP.md](DOCKER_SETUP.md) and [USER_LOOKUP_METHODS.md](USER_LOOKUP_METHODS.md).

## Usage Examples

```bash
# Query all logged-in users
finger @localhost

# Query specific user
finger username@localhost

# Verbose output
/W username@localhost
```

## Continuous Integration

This project includes automated testing:
- **Compile checks** with strict compiler warnings
- **Docker container tests** with live finger protocol testing
- **Code quality checks** for unsafe patterns

See [CI_WORKFLOWS.md](CI_WORKFLOWS.md) for details.

## Security Audits

Recent security audit fixed:
- Buffer overflow vulnerabilities (unbounded strcpy)
- Off-by-one errors in string handling
- Bounds checking for array access
- Sign comparison warnings

See commit history for details.

Regards,
Mike Gran spk121@yahoo.com
