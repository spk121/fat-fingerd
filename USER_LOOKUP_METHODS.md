# User Lookup Method Comparison

## D-Bus Method (DEFAULT)

**Environment Variable:** `FINGERD_LOOKUP_METHOD=dbus`

**Advantages:**
- ✅ No access to `/etc/passwd` needed (more secure)
- ✅ No access to `/etc/shadow` needed
- ✅ Queries user data through systemd service
- ✅ Proper sandbox boundary respect
- ✅ Works well in containers with D-Bus socket mounted

**Requirements:**
- `/run/dbus/system_bus_socket` mounted (read-only)
- `/var/run/utmp` mounted (read-only) - for logged-in users
- `/home` mounted (read-only) - for .plan/.project files

**Docker Volume Mounts:**
```bash
docker run -d \
  --name fingerd \
  -p 79:79 \
  -v /run/dbus/system_bus_socket:/run/dbus/system_bus_socket:ro \
  -v /var/run/utmp:/var/run/utmp:ro \
  -v /home:/home:ro \
  fingerd
```

## Traditional getpwnam() Method

**Environment Variable:** `FINGERD_LOOKUP_METHOD=getpwnam`

**Advantages:**
- Simpler, well-established method
- Works on systems without systemd D-Bus

**Disadvantages:**
- ❌ Requires mounting `/etc/passwd` (less secure)
- ❌ Security risk in containers
- ❌ Exposes system user database

**Requirements:**
- `/etc/passwd` mounted (read-only)
- `/var/run/utmp` mounted (read-only) - for logged-in users
- `/home` mounted (read-only) - for .plan/.project files

**Docker Volume Mounts:**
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

## Security Recommendation

**Use D-Bus method** in containerized environments. It provides:
- Better separation of concerns
- Proper systemd integration
- Reduced attack surface
- No need to expose passwd database to container

## Testing

To verify which method is being used, check the logs:

```bash
docker logs fingerd | grep "Using.*for user lookup"
```

You should see:
- `Using D-Bus for user lookup (default)` - D-Bus method active
- `Using getpwnam for user lookup` - Traditional method active
