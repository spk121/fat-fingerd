# GitHub Actions Workflows

This directory contains automated testing workflows for fingerd.

## Workflows

- **ci.yml** - Full CI suite (compile + Docker tests) - Recommended
- **docker-ci.yml** - Standalone Docker container testing
- **build-ci.yml** - Native C compilation testing

## Documentation

For complete documentation, see the project root [CI_WORKFLOWS.md](../../CI_WORKFLOWS.md)

## Quick Start

Workflows run automatically on:
- Push to `master` or `main` branch
- Pull requests to `master` or `main` branch

View results in the GitHub Actions tab of the repository.

## Local Testing

Install and run workflows locally with `act`:

```bash
# Install act (GitHub Actions runner)
brew install act  # macOS
# or see https://github.com/nektos/act for other OS

# Run workflow
act -j compile           # Compile check
act -j build-and-test    # Docker tests
act                      # All jobs
```

## Branch Protection

Enable branch protection to require CI passing:
1. Settings → Branches → Branch Protection Rules
2. Add rule for `main` or `master`
3. Enable "Require status checks to pass before merging"
4. Select "Full CI Suite" as required check
