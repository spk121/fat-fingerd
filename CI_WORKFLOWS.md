# GitHub Actions CI Workflows

This project includes comprehensive continuous integration testing through GitHub Actions.

## Workflow Files

### 1. `ci.yml` - Full CI Suite (Recommended)

The main workflow that runs both native build tests and Docker container tests.

**What it does:**
1. Compiles the C code with strict compiler warnings
2. Builds the Docker image
3. Starts the fingerd container
4. Waits for port 79 to become responsive
5. Runs three finger client tests:
   - Query all logged-in users
   - Query with verbose flag
   - Query specific user
6. Verifies responses are valid
7. Cleans up and reports results

**Triggers:**
- Push to `master` or `main` branch
- Pull requests to `master` or `main` branch

**Status Badge:**
Add to README.md:
```markdown
[![CI Status](https://github.com/spk121/fat-fingerd/workflows/Full%20CI%20Suite/badge.svg)](https://github.com/spk121/fat-fingerd/actions)
```

### 2. `docker-ci.yml` - Docker Container Testing

Standalone workflow focused on Docker container validation.

**Tests:**
1. Builds Docker image from Dockerfile.dbus
2. Starts container with:
   - Port 79 exposed
   - Required volume mounts (utmp, home)
3. Waits for service to be ready (up to 15 seconds)
4. Installs finger client
5. Runs three test scenarios:
   - `finger @localhost` - List all users
   - `/W root` - Verbose query
   - `root` - Specific user query
6. Validates responses contain expected patterns
7. Reports detailed output

**Success Criteria:**
- Container starts without errors
- Port 79 is accessible
- Finger queries return valid responses
- All test assertions pass

### 3. `build-ci.yml` - Native Build Testing

Tests the native C build process.

**Tests:**
1. Compiles with:
   - `-Wall -Wextra` - Maximum warnings
   - `-Wformat-security` - Format string safety
   - `-Wsign-compare` - Type safety
   - `-Wstrict-overflow` - Overflow detection
2. Verifies executable and dependencies
3. Checks for unsafe string functions:
   - strcpy/strcat (unbounded copying)
   - sprintf (unbounded formatting)
   - gets (deprecated, removed)
4. Reports any issues

**Success Criteria:**
- Zero compilation errors
- Zero compiler warnings
- No unsafe string functions used
- All checks pass

## Test Details

### Docker Test Scenarios

#### Test 1: List All Users
```bash
finger @localhost
```
**Expected Response:** Contains "Login", "TTY", "When", "Host", "No such", or "Error"

#### Test 2: Verbose Query
```bash
echo "/W root" | nc localhost 79
```
**Expected Response:** Any non-empty response

#### Test 3: Specific User
```bash
echo "root" | nc localhost 79
```
**Expected Response:** Contains "Login", "Directory", "Shell", or "No such user"

## Running Workflows Locally

### Using act (GitHub Actions Local Runner)

Install act:
```bash
# macOS
brew install act

# Ubuntu/Debian
wget https://github.com/nektos/act/releases/download/v0.2.56/act_Linux_x86_64.tar.gz
tar xf act_Linux_x86_64.tar.gz
sudo mv act /usr/local/bin/
```

Run workflows locally:
```bash
# Run main CI suite
act -j compile

# Run Docker tests
act -j build-and-test

# Run all jobs
act
```

### Manual Testing

Run the same tests manually:

```bash
# 1. Build
make clean && make

# 2. Build Docker image
docker build -f Dockerfile.dbus -t fingerd:test .

# 3. Start container
docker run -d --name fingerd-test -p 79:79 \
  -v /var/run/utmp:/var/run/utmp:ro \
  -v /home:/home:ro \
  fingerd:test

# 4. Install finger client
sudo apt-get install finger

# 5. Run tests
finger @localhost
echo "/W root" | nc localhost 79
echo "root" | nc localhost 79

# 6. Cleanup
docker stop fingerd-test
docker rm fingerd-test
```

## Workflow Output

Each workflow provides:
- Build status (success/failure)
- Compilation output (if applicable)
- Test results with pass/fail status
- Container logs (on failure)
- Summary of all checks performed

## Failure Troubleshooting

### "fingerd failed to start within timeout"
- Check Docker logs for startup errors
- Verify systemd and D-Bus are available in runner
- Increase timeout if system is slow

### "Did not receive expected finger response"
- Verify port 79 is accessible
- Check firewall rules (shouldn't be an issue in CI)
- Verify container is still running

### Compiler warnings detected
- Fix the warnings indicated in the logs
- Review changes to fingerd.c
- Run locally: `gcc -Wall -Wextra -O2 -std=c99 -D_GNU_SOURCE fingerd.c -lsystemd`

## CI Status Page

View all workflow runs:
- GitHub web interface: Actions tab in repository
- Status badge: Added to README.md
- Detailed logs: Click on specific run for full output

## Integration with Branch Protection

Recommended GitHub branch protection rules:
- Require CI to pass before merge
- Dismiss stale pull request approvals on new commits
- Require up-to-date branches before merging

Configuration:
1. Go to Repository Settings
2. Branches → Branch protection rules
3. Add rule for `main`/`master`
4. Enable "Require status checks to pass before merging"
5. Select "Full CI Suite" (ci.yml) as required check

## See Also

- `.github/workflows/ci.yml` - Main workflow
- `.github/workflows/docker-ci.yml` - Docker-specific tests
- `.github/workflows/build-ci.yml` - Build-specific tests
- `Dockerfile.dbus` - Docker image configuration
- `DOCKER_SETUP.md` - Container deployment guide
