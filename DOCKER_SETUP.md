# Running fingerd in Docker with D-Bus User Lookup

## Overview

This fingerd implementation includes dual-mode user lookup:
- **D-Bus method (DEFAULT)**: Secure, container-friendly, queries systemd
- **getpwnam() method**: Traditional, requires /etc/passwd access

## Quick Start with D-Bus (Recommended)

### Using docker-compose (easiest):
```bash
docker-compose -f docker-compose.dbus.yml up -d
```

### Using docker directly:
```bash
docker build -f Dockerfile.dbus -t fingerd .

docker run -d \
  --name fingerd \
  -p 79:79 \
  -v /run/dbus/system_bus_socket:/run/dbus/system_bus_socket:ro \
  -v /var/run/utmp:/var/run/utmp:ro \
  -v /home:/home:ro \
  fingerd
```

## Why D-Bus is Better for Containers

### Volume Mounts Needed (D-Bus):
- ✅ `/run/dbus/system_bus_socket` - Secure inter-process communication
- ✅ `/var/run/utmp` - Shows logged-in users
- ✅ `/home` - Reads user .plan and .project files

### Volume Mounts Avoided:
- ✅ **NO** `/etc/passwd` - Sensitive system database
- ✅ **NO** `/etc/shadow` - Cryptographic secrets

## Testing the Container

### Test basic finger query:
```bash
finger @localhost:79
```

### Test with a username:
```bash
finger username@localhost:79
```

### Check logs to verify lookup method:
```bash
docker logs fingerd | grep lookup
```

You should see one of:
- `Using D-Bus for user lookup (default)`
- `Using getpwnam for user lookup`

## If You Need getpwnam() Instead

Create a simple Dockerfile:
```dockerfile
FROM ubuntu:latest
RUN apt-get update && apt-get install -y libsystemd-dev build-essential
WORKDIR /app
COPY fingerd.c Makefile ./
RUN make
EXPOSE 79
ENV FINGERD_LOOKUP_METHOD=getpwnam
CMD ["./fingerd"]
```

Then run with:
```bash
docker run -d \
  --name fingerd \
  -p 79:79 \
  -e FINGERD_LOOKUP_METHOD=getpwnam \
  -v /etc/passwd:/etc/passwd:ro \
  -v /var/run/utmp:/var/run/utmp:ro \
  -v /home:/home:ro \
  fingerd
```

## Security Best Practices

1. **Use D-Bus method** - Most secure for containerized deployments
2. **Mount as read-only** - All volume mounts should use `:ro` flag
3. **Limit network exposure** - Only expose port 79 to trusted networks
4. **Regular updates** - Keep base image and dependencies updated
5. **Non-root user** - Container automatically drops privileges to `nobody`

## Troubleshooting

### "Cannot find user 'nobody'"
- Ensure `/etc/passwd` is mounted if using getpwnam
- Or use D-Bus method which queries the system

### "No such user" errors
- Verify user exists on host system
- Check that volume mounts are properly configured
- Examine container logs for more details

### D-Bus connection errors
- Verify `/run/dbus/system_bus_socket` exists on host
- Ensure it's mounted read-only into container
- Check that systemd-bus-daemon is running on host

## See Also

- `USER_LOOKUP_METHODS.md` - Detailed comparison of lookup methods
- `fingerd.c` - Source code with implementation details
- `Makefile` - Build configuration
