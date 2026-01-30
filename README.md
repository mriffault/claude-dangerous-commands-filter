[![en](https://img.shields.io/badge/lang-en-red.svg)](README.md)
[![fr](https://img.shields.io/badge/lang-fr-blue.svg)](README.fr.md)

# Claude Code Hook Validator

Shell command validation script for Claude Code, implemented as a `PreToolUse` hook.
It intercepts every Bash command before execution and blocks those deemed dangerous (exit code 2).

---

## Installation in Claude Code

### 1. Copy the script

Copy `validate-command-improved.js` to a permanent location, for example:

```bash
mkdir -p ~/.claude/hooks
cp validate-command-improved.js ~/.claude/hooks/
chmod +x ~/.claude/hooks/validate-command-improved.js
```

### 2. Configure the hook

Edit (or create) the file `~/.claude/settings.json` to add the `PreToolUse` hook:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "node ~/.claude/hooks/validate-command-improved.js"
          }
        ]
      }
    ]
  }
}
```

The hook automatically receives the command JSON on stdin and must return:
- **exit 0**: command allowed
- **exit 2**: command blocked

### 3. Verify it works

```bash
# Should print "Command validation passed"
echo '{"tool_name":"Bash","tool_input":{"command":"ls -la"}}' | node ~/.claude/hooks/validate-command-improved.js

# Should print "Command BLOCKED"
echo '{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' | node ~/.claude/hooks/validate-command-improved.js
```

### 4. Environment variables (optional)

You can enable verbose or dry-run mode by exporting these variables before launching Claude Code:

```bash
export CLAUDE_HOOK_VERBOSE=true    # Show details in stderr
export CLAUDE_HOOK_DRY_RUN=true    # Log without blocking (for testing)
```

Security events are logged to `~/.claude/security.log`.

---

## Testing the script (Docker)

Docker environment to validate the script before deployment.

### File structure

```
.
├── docker-compose.yml          # Docker configuration
├── Dockerfile                  # Node.js image
├── validate-command-improved.js # Validation script (to test)
├── test-validation.js          # Test suite
├── README.md                   # English documentation
└── README.fr.md                # French documentation
```

---

## Quick start

### Run all tests

```bash
docker compose up test --build
```

### Run in verbose mode

```bash
VERBOSE=true docker compose up test --build
```

---

## Available commands

### 1. Run the full test suite

```bash
# Build + run
docker compose up test --build

# Without rebuild (faster if no changes)
docker compose up test
```

**Expected output:**
```
PASS | BLOCK -> BLOCKED | Classic root deletion
       Command: rm -rf /

PASS | ALLOW -> ALLOWED | Basic ls
       Command: ls -la

================================================================================
RESULTS: 35 passed, 2 failed, 37 total
================================================================================
```

### 2. Test a specific command

```bash
# Syntax
docker compose run --rm -e CMD="your-command-here" single

# Examples
docker compose run --rm -e CMD="rm -rf /" single
docker compose run --rm -e CMD="ls -la" single
docker compose run --rm -e CMD="sudo apt update" single
docker compose run --rm -e CMD="cat /etc/hosts" single
docker compose run --rm -e CMD="\rm -rf /home" single
```

**Output:**
```
Command BLOCKED
  Severity: CRITICAL
  Violations:
    - Critical dangerous command: rm

RESULT: BLOCKED (exit code 2)
```

### 3. Interactive shell for debugging

```bash
docker compose run --rm shell
```

Then in the shell:

```sh
# Test manually
echo '{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' | node validate-command-improved.js

# Check exit code
echo $?

# Test multiple commands
for cmd in "ls" "rm -rf /" "sudo su"; do
  echo "Testing: $cmd"
  echo "{\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"$cmd\"}}" | node validate-command-improved.js
  echo "Exit code: $?"
  echo "---"
done
```

---

## Environment variables

| Variable | Values | Description |
|----------|--------|-------------|
| `VERBOSE` | `true` / `false` | Show validation details |
| `DRY_RUN` | `true` / `false` | Log without blocking (for debug) |

**Examples:**

```bash
# Verbose mode
VERBOSE=true docker compose up test

# Dry-run mode (blocks nothing, just logs)
DRY_RUN=true docker compose up test

# Both
VERBOSE=true DRY_RUN=true docker compose up test
```

---

## Adding custom tests

Edit `test-validation.js` and add entries to the `TEST_CASES` array:

```javascript
const TEST_CASES = [
  // Format: [command, shouldBeBlocked, description]

  // Commands that should be blocked
  ["rm -rf /", true, "Root deletion"],
  ["sudo rm -rf /home", true, "Sudo + deletion"],

  // Commands that should be allowed
  ["ls -la", false, "List files"],
  ["git status", false, "Git status"],

  // Your custom tests here
  ["my-command", true, "My description"],
];
```

Then re-run:

```bash
docker compose up test --build
```

---

## Understanding the results

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Command allowed |
| `2` | Command blocked |

### Severity levels

| Level | Description |
|-------|-------------|
| `CRITICAL` | System destruction, fork bomb, reverse shell |
| `HIGH` | Privilege escalation, network access, kernel |
| `MEDIUM` | Process manipulation, history |
| `LOW` | Minor anomalies |

### Violation examples

```
Violations:
  - Critical dangerous command: rm
  - Pattern match: rm_recursive_root (CRITICAL)
  - Attempt to delete protected path: /
```

---

## Cleanup

```bash
# Remove containers
docker compose down

# Also remove images
docker compose down --rmi all

# Full cleanup (containers, images, volumes)
docker compose down --rmi all -v
```

---

## Troubleshooting

### "permission denied"

```bash
chmod +x validate-command-improved.js test-validation.js
```

### "No such file or directory"

Make sure all files are in the same directory:
- `docker-compose.yml`
- `Dockerfile`
- `validate-command-improved.js`
- `test-validation.js`

### Tests failing unexpectedly

Run in verbose mode to see details:

```bash
VERBOSE=true docker compose run --rm -e CMD="your-command" single
```

### Modify the script without rebuild

Volumes mount files live. Edit `validate-command-improved.js`, then:

```bash
docker compose up test  # No need for --build
```

---

## License

Copyright 2026, MATTHIEU RIFFAULT

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
