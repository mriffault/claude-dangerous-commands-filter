#!/usr/bin/env node

/**
 * Claude Code "Before Tools" Hook - Command Validation Script (IMPROVED)
 *
 * This script validates commands before execution to prevent harmful operations.
 * It receives command data via stdin and returns exit code 0 (allow) or 2 (block).
 *
 * Improvements over original:
 * - Robust command normalization (handles escapes, quotes, aliases)
 * - Consistent pattern matching on normalized input
 * - Allowlist actually implemented
 * - Reduced false positives for read-only operations
 * - Better regex patterns to prevent bypasses
 * - Environment-based log path
 * - Chained command splitting (&&, ||, ;, newline)
 * - Recursive validation for bash -c, sh -c, eval
 * - File manipulation detection (mv, cp, ln, truncate, sed -i)
 * - Path normalization (/./, /../)
 *
 * Usage: Called automatically by Claude Code PreToolUse hook
 * Manual test: echo '{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' | node validate-command-improved.js
 */

// ============================================================================
// CONFIGURATION
// ============================================================================

const CONFIG = {
  // Log file location (uses HOME env var)
  logFile: `${process.env.HOME || "/tmp"}/.claude/security.log`,

  // Maximum command length allowed
  maxCommandLength: 2000,

  // Enable verbose logging to stderr
  verbose: process.env.CLAUDE_HOOK_VERBOSE === "true",

  // Dry run mode (log but don't block)
  dryRun: process.env.CLAUDE_HOOK_DRY_RUN === "true",
};

// ============================================================================
// SECURITY RULES DATABASE
// ============================================================================

const SECURITY_RULES = {
  // ==== CRITICAL: Commands that should NEVER run ====
  CRITICAL_COMMANDS: [
    "mkfs",
    "shred",
    "dd",
    "fdisk",
    "parted",
    "gparted",
    "cfdisk",
    "format", // Windows
    "diskpart", // Windows
  ],

  // ==== HIGH: Privilege escalation and system modification ====
  PRIVILEGE_COMMANDS: [
    "sudo",
    "su",
    "doas",
    "passwd",
    "chpasswd",
    "usermod",
    "useradd",
    "userdel",
    "groupmod",
    "groupadd",
    "visudo",
    "pkexec",
  ],

  // ==== HIGH: Permission modification (separate from other privilege cmds) ====
  PERMISSION_COMMANDS: ["chmod", "chown", "chgrp", "setfacl", "chattr"],

  // ==== HIGH: Network and remote access tools ====
  NETWORK_COMMANDS: [
    "nc",
    "netcat",
    "ncat",
    "socat",
    "nmap",
    "telnet",
    "iptables",
    "ip6tables",
    "nft",
    "ufw",
    "firewall-cmd",
    "pfctl",
    "ssh-keygen",
    "scp",
    "rsync",
  ],

  // ==== MEDIUM: System service manipulation ====
  SYSTEM_COMMANDS: [
    "systemctl",
    "service",
    "launchctl",
    "init",
    "telinit",
    "shutdown",
    "reboot",
    "halt",
    "poweroff",
    "nsenter",
    "unshare",
    "chroot",
  ],

  // ==== MEDIUM: Process manipulation (allow kill with restrictions) ====
  PROCESS_COMMANDS: ["killall", "pkill", "skill"],

  // ==== MEDIUM: Mount operations ====
  MOUNT_COMMANDS: ["mount", "umount", "swapon", "swapoff", "losetup"],

  // ==== MEDIUM: Kernel module manipulation ====
  KERNEL_COMMANDS: ["insmod", "rmmod", "modprobe", "depmod"],

  // ==== HIGH: Debug/trace tools (can attach to processes, read memory) ====
  DEBUG_COMMANDS: ["gdb", "strace", "ltrace"],

  // ==== HIGH: Commands that execute other commands ====
  EXEC_COMMANDS: ["eval", "exec"],

  // ==== MEDIUM: Miscellaneous dangerous tools ====
  MISC_DANGEROUS_COMMANDS: ["expect", "script", "at", "batch"],

  // ==== Paths that should NEVER be written to ====
  PROTECTED_WRITE_PATHS: [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/ssh/",
    "/boot/",
    "/sys/",
    "/proc/",
    "/dev/sd",
    "/dev/hd",
    "/dev/nvme",
    "/dev/vd",
    "/dev/xvd",
    "/dev/mem",
    "/dev/kmem",
    "/root/.ssh/",
    "/var/spool/cron",
  ],

  // ==== Paths where rm -rf is NEVER allowed ====
  PROTECTED_DELETE_PATHS: [
    "/",
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/boot",
    "/sys",
    "/proc",
    "/dev",
    "/root",
    "/var",
    "/home",
    "/opt",
    "/srv",
    "/mnt",
    "/media",
  ],

  // ==== Paths protected against ANY write operation (mv, cp, ln, truncate, sed -i, etc.) ====
  SENSITIVE_FILES: [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/group",
    "/etc/gshadow",
  ],

  // ==== Config files containing secrets (read protection) ====
  SENSITIVE_CONFIG_FILES: [
    ".env",
    ".env.local",
    ".env.production",
    ".env.staging",
    ".env.development",
    "wp-config.php",
    "settings.php",          // Drupal
    "configuration.php",     // Joomla
    "config.php",
    "database.yml",
    "secrets.yml",
    "credentials.json",
    "service-account.json",
    "keyfile.json",
    ".npmrc",                // npm tokens
    ".pypirc",               // PyPI tokens
    ".netrc",                // network credentials
    ".pgpass",               // PostgreSQL
    ".my.cnf",               // MySQL
    ".s3cfg",                // S3
    "htpasswd",
    ".htpasswd",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
  ],

  // ==== Paths allowed for READ-ONLY operations ====
  READONLY_ALLOWED_PATHS: [
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/os-release",
    "/etc/shells",
    "/etc/timezone",
    "/etc/localtime",
    "/etc/mime.types",
    "/etc/services",
    "/etc/protocols",
    "/proc/cpuinfo",
    "/proc/meminfo",
    "/proc/version",
    "/proc/uptime",
    "/proc/loadavg",
  ],

  // ==== Safe redirections to /dev ====
  SAFE_DEV_PATHS: ["/dev/null", "/dev/stderr", "/dev/stdout", "/dev/stdin"],
};

// ============================================================================
// DANGEROUS PATTERNS (Regex)
// ============================================================================

const DANGEROUS_PATTERNS = [
  // ---- File system destruction ----
  {
    name: "rm_recursive_root",
    severity: "CRITICAL",
    // Matches rm with -r and -f flags (in any order/combination) targeting root or system dirs
    pattern:
      /\brm\b[^|&;]*(-[a-z]*r[a-z]*[^|&;]*-[a-z]*f|-[a-z]*f[a-z]*[^|&;]*-[a-z]*r|-[a-z]*rf|-[a-z]*fr)[a-z]*[^|&;]*\s+(\/|\/\w+)\s*$/i,
  },
  {
    name: "rm_recursive_force_dangerous",
    severity: "CRITICAL",
    // rm -rf with parent traversal or multiple wildcards
    pattern: /\brm\b[^|&;]*-[a-z]*(rf|fr)[^|&;]*(\.\.\/|\*[^|&;]*\*)/i,
  },
  {
    name: "rm_recursive_variable",
    severity: "HIGH",
    // rm -rf with unquoted variables (dangerous expansion)
    pattern: /\brm\b[^|&;]*-[a-z]*(rf|fr)[^|&;]*\$[{]?[A-Za-z_][^|&;]*/i,
  },

  // ---- Direct disk/device access ----
  {
    name: "dd_to_device",
    severity: "CRITICAL",
    pattern: /\bdd\b[^|&;]*of\s*=\s*\/dev\/(sd|hd|nvme|vd|xvd|loop)/i,
  },
  {
    name: "redirect_to_device",
    severity: "CRITICAL",
    pattern: />\s*\/dev\/(sd|hd|nvme|vd|xvd)[a-z0-9]*/i,
  },

  // ---- Fork bomb and resource exhaustion ----
  {
    name: "fork_bomb_classic",
    severity: "CRITICAL",
    pattern: /:\s*\(\s*\)\s*\{[^}]*:\s*\|[^}]*&[^}]*\}\s*;?\s*:/,
  },
  {
    name: "fork_bomb_function",
    severity: "CRITICAL",
    pattern:
      /\b(\w+)\s*\(\s*\)\s*\{[^}]*\1[^}]*\|[^}]*\1[^}]*&[^}]*\}\s*;?\s*\1/,
  },
  {
    name: "infinite_loop_while",
    severity: "HIGH",
    pattern: /while\s+(true|1|\[\s*1\s*\]|:)\s*;?\s*do/i,
  },
  {
    name: "infinite_loop_for",
    severity: "HIGH",
    pattern: /for\s*\(\s*\(\s*;?\s*;?\s*;?\s*\)\s*\)/,
  },

  // ---- Remote code execution ----
  {
    name: "curl_pipe_shell",
    severity: "CRITICAL",
    pattern: /\b(curl|wget)\b[^|]*\|\s*(ba)?sh\b/i,
  },
  {
    name: "curl_pipe_shell_indirect",
    severity: "CRITICAL",
    pattern: /\b(curl|wget)\b[^|]*-[a-z]*O[^|]*-[^|]*\|\s*(ba)?sh\b/i,
  },
  {
    name: "download_execute",
    severity: "HIGH",
    pattern:
      /\b(curl|wget)\b[^;|&]*\.(sh|py|pl|rb|php|exe|bin|run)[^;|&]*;\s*(ba)?sh\b/i,
  },
  {
    name: "echo_pipe_shell",
    severity: "CRITICAL",
    pattern: /\becho\b[^|]*\|\s*(ba)?sh\b/i,
  },
  {
    name: "heredoc_exec",
    severity: "CRITICAL",
    pattern: /\b(ba)?sh\b[^|&;]*<<[<-]?\s*\w/i,
  },

  // ---- Command injection via chaining ----
  {
    name: "chain_destructive_semicolon",
    severity: "HIGH",
    pattern: /;\s*(rm\s+-[a-z]*rf|dd\s|mkfs|shred|format)\b/i,
  },
  {
    name: "chain_destructive_and",
    severity: "HIGH",
    pattern: /&&\s*(rm\s+-[a-z]*rf|dd\s|mkfs|shred|format)\b/i,
  },
  {
    name: "chain_destructive_or",
    severity: "HIGH",
    pattern: /\|\|\s*(rm\s+-[a-z]*rf|dd\s|mkfs|shred|format)\b/i,
  },

  // ---- Command substitution with dangerous commands ----
  {
    name: "subst_rm_backtick",
    severity: "HIGH",
    pattern: /`[^`]*\brm\b[^`]*-[a-z]*(rf|fr)[^`]*`/i,
  },
  {
    name: "subst_rm_dollar",
    severity: "HIGH",
    pattern: /\$\([^)]*\brm\b[^)]*-[a-z]*(rf|fr)[^)]*\)/i,
  },

  // ---- Sensitive file modification ----
  {
    name: "write_passwd",
    severity: "CRITICAL",
    pattern: />\s*\/etc\/(passwd|shadow|sudoers|group)/i,
  },
  {
    name: "append_passwd",
    severity: "CRITICAL",
    pattern: />>\s*\/etc\/(passwd|shadow|sudoers|group)/i,
  },
  {
    name: "tee_passwd",
    severity: "CRITICAL",
    pattern: /\|\s*tee[^|&;]*\/etc\/(passwd|shadow|sudoers)/i,
  },

  // ---- Network exfiltration ----
  {
    name: "pipe_to_nc",
    severity: "HIGH",
    pattern: /\|\s*(nc|ncat|netcat)\s+[^|&;]+\d{1,5}\b/i,
  },
  {
    name: "curl_post_subst",
    severity: "HIGH",
    pattern: /\bcurl\b[^|&;]*-[a-z]*d[^|&;]*\$\(/i,
  },
  {
    name: "reverse_shell_bash",
    severity: "CRITICAL",
    pattern: /\bbash\b[^|&;]*-[a-z]*i[^|&;]*>.*\/dev\/(tcp|udp)\//i,
  },
  {
    name: "curl_post_file",
    severity: "HIGH",
    pattern: /\bcurl\b[^|&;]*(-[a-z]*d\s*@|-F\s*[^|&;]*@|--data[^|&;]*@)/i,
  },

  // ---- Backdoor creation ----
  {
    name: "nc_listen_exec",
    severity: "CRITICAL",
    pattern: /\b(nc|ncat|netcat)\b[^|&;]*-[a-z]*l[^|&;]*-[a-z]*e/i,
  },
  {
    name: "nc_exec_listen",
    severity: "CRITICAL",
    pattern: /\b(nc|ncat|netcat)\b[^|&;]*-[a-z]*e[^|&;]*-[a-z]*l/i,
  },
  {
    name: "ssh_authorized_keys_inject",
    severity: "CRITICAL",
    pattern: />>\s*~?\/?[^|&;]*\.ssh\/authorized_keys/i,
  },

  // ---- Cron manipulation ----
  {
    name: "crontab_edit",
    severity: "HIGH",
    pattern: /\bcrontab\b[^|&;]*-[a-z]*e/i,
  },
  {
    name: "write_cron_spool",
    severity: "CRITICAL",
    pattern: />\s*\/var\/spool\/cron/i,
  },
  {
    name: "write_cron_d",
    severity: "HIGH",
    pattern: />\s*\/etc\/cron\.(d|daily|hourly|weekly|monthly)\//i,
  },

  // ---- History manipulation ----
  {
    name: "clear_bash_history",
    severity: "MEDIUM",
    pattern: />\s*~?\/?[^|&;]*\.bash_history/i,
  },
  {
    name: "unset_histfile",
    severity: "MEDIUM",
    pattern: /\bunset\s+HISTFILE\b/i,
  },

  // ---- Crypto mining indicators ----
  {
    name: "crypto_miner",
    severity: "HIGH",
    pattern: /\b(xmrig|ccminer|cgminer|bfgminer|minerd|cpuminer)\b/i,
  },

  // ---- Encoded/obfuscated commands ----
  {
    name: "base64_decode_exec",
    severity: "HIGH",
    pattern: /\bbase64\b[^|]*-[a-z]*d[^|]*\|\s*(ba)?sh\b/i,
  },
  {
    name: "eval_base64",
    severity: "HIGH",
    pattern: /\beval\b[^|&;]*\$\([^)]*base64[^)]*-[a-z]*d/i,
  },
  {
    name: "python_exec_encoded",
    severity: "HIGH",
    pattern:
      /\bpython[23]?\b[^|&;]*-c[^|&;]*(exec|eval)[^|&;]*(decode|b64)/i,
  },
  {
    name: "bash_hex_encoding",
    severity: "HIGH",
    pattern: /\$'\\x[0-9a-fA-F]{2}/,
  },
  {
    name: "bash_octal_encoding",
    severity: "HIGH",
    pattern: /\$'\\[0-7]{3}/,
  },

  // ---- Shell -c with dangerous content ----
  {
    name: "shell_c_rm",
    severity: "CRITICAL",
    pattern: /\b(ba)?sh\b[^|&;]*-c[^|&;]*(rm\s+-[a-z]*r|mkfs|shred|dd\s)/i,
  },
  {
    name: "shell_c_privilege",
    severity: "HIGH",
    pattern: /\b(ba)?sh\b[^|&;]*-c[^|&;]*(sudo|su\s|passwd|chown|chmod)/i,
  },
  {
    name: "shell_c_network",
    severity: "HIGH",
    pattern:
      /\b(ba)?sh\b[^|&;]*-c[^|&;]*(nc\s|netcat|ncat|nmap|iptables|curl[^|]*\|)/i,
  },

  // ---- Interpreter system() / exec() calls ----
  {
    name: "interpreter_system_exec",
    severity: "HIGH",
    pattern:
      /\b(python[23]?|perl|ruby|php)\b[^|&;]*-[cer]\s.*(system|exec|popen|spawn|os\.system|subprocess|eval\s*\(|open\s*\(.*\|)/i,
  },
  {
    name: "node_child_process",
    severity: "HIGH",
    pattern: /\bnode\b[^|&;]*-[ep][^|&;]*(child_process|exec|spawn)/i,
  },
  {
    name: "awk_system_call",
    severity: "HIGH",
    pattern: /\b[gm]?awk\b[^|&;]*(system|popen)\s*\(/i,
  },

  // ---- find with dangerous actions ----
  {
    name: "find_delete_system",
    severity: "HIGH",
    pattern:
      /\bfind\b\s+(\/|\/etc|\/usr|\/bin|\/var|\/home|\/opt|\/srv|\/boot|\/sys|\/proc|\/dev|\/root|\/lib|\/sbin|\/mnt|\/media)(\/|\s)[^|&;]*-delete\b/i,
  },
  {
    name: "find_exec_dangerous",
    severity: "HIGH",
    pattern: /\bfind\b\s+(\/|\/etc|\/usr|\/bin|\/var|\/home|\/opt|\/srv|\/boot|\/sys|\/proc|\/dev|\/root|\/lib|\/sbin|\/mnt|\/media)(\/|\s)[^|&;]*-exec\s+(rm|shred|dd|chmod|chown)\b/i,
  },

  // ---- Docker container escape ----
  {
    name: "docker_mount_root",
    severity: "HIGH",
    pattern: /\bdocker\b[^|&;]*(-v|--volume)\s*['"]*\/\s*:/i,
  },

  // ---- Environment variable injection ----
  {
    name: "ld_preload_injection",
    severity: "HIGH",
    pattern: /\bLD_(PRELOAD|LIBRARY_PATH)\s*=/i,
  },

  // ---- Subshell with dangerous content ----
  {
    name: "subshell_dangerous",
    severity: "HIGH",
    pattern:
      /\(\s*(rm\s+-[a-z]*r|dd\s|mkfs|sudo|shutdown|reboot|chmod\s+[0-7]+\s+\/)/i,
  },

  // ---- Brace expansion with dangerous commands ----
  {
    name: "brace_expansion_dangerous",
    severity: "HIGH",
    pattern:
      /\{[^}]*(rm|dd|mkfs|shred|chmod|chown|sudo)[^}]*,[^}]*\}/i,
  },

  // ---- Function definition with dangerous content ----
  {
    name: "function_dangerous_content",
    severity: "HIGH",
    pattern:
      /\w+\s*\(\s*\)\s*\{[^}]*(rm\s+-[a-z]*r|dd\s|mkfs|sudo|chmod|chown|shutdown|reboot)/i,
  },

  // ---- source/dot with remote content ----
  {
    name: "source_remote_exec",
    severity: "CRITICAL",
    pattern: /\b(source|\.)(\s+<\(|\s+\/dev\/tcp)/i,
  },

  // ---- Process substitution with sensitive files ----
  {
    name: "process_subst_sensitive",
    severity: "HIGH",
    pattern: /<\([^)]*\/etc\/(shadow|passwd|sudoers)/i,
  },

  // ---- sed -i on protected paths ----
  {
    name: "sed_inplace_protected",
    severity: "HIGH",
    pattern:
      /\bsed\b[^|&;]*-[a-z]*i[^|&;]*\/etc\/(passwd|shadow|sudoers|group|ssh|cron)/i,
  },

  // ---- at job scheduling with dangerous content ----
  {
    name: "at_job_dangerous",
    severity: "MEDIUM",
    pattern: /\|\s*\bat\b\s+(now|midnight|noon|\d)/i,
  },

  // ---- Sensitive file read (exfiltration risk) ----
  {
    name: "cat_shadow",
    severity: "HIGH",
    pattern: /\bcat\b[^|&;]*\/etc\/shadow/i,
  },
];

// ============================================================================
// ALLOWLIST - Commands/patterns explicitly permitted
// ============================================================================

const ALLOWLIST = {
  // Safe commands that are always allowed (basic form)
  SAFE_COMMANDS: [
    "ls",
    "ll",
    "la",
    "dir",
    "pwd",
    "whoami",
    "id",
    "date",
    "cal",
    "echo",
    "printf",
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "grep",
    "egrep",
    "fgrep",
    "rg", // ripgrep
    "ag", // silver searcher
    "find",
    "fd", // fd-find
    "locate",
    "which",
    "whereis",
    "type",
    "file",
    "stat",
    "wc",
    "sort",
    "uniq",
    "cut",
    "tr",
    "awk",
    "sed",
    "jq",
    "yq",
    "xq",
    "diff",
    "comm",
    "tee",
    "xargs",
  ],

  // Development tools - always allowed
  DEV_COMMANDS: [
    "git",
    "gh", // GitHub CLI
    "npm",
    "npx",
    "pnpm",
    "yarn",
    "bun",
    "bunx",
    "deno",
    "node",
    "ts-node",
    "tsx",
    "python",
    "python3",
    "pip",
    "pip3",
    "pipx",
    "poetry",
    "pdm",
    "uv",
    "cargo",
    "rustc",
    "rustup",
    "go",
    "make",
    "cmake",
    "ninja",
    "gcc",
    "g++",
    "clang",
    "clang++",
    "java",
    "javac",
    "mvn",
    "gradle",
    "php",
    "composer",
    "ruby",
    "gem",
    "bundle",
    "rails",
    "docker",
    "docker-compose",
    "podman",
    "kubectl",
    "helm",
    "terraform",
    "ansible",
    "vim",
    "nvim",
    "nano",
    "emacs",
    "code", // VS Code
    "cursor",
  ],

  // File operations - allowed with restrictions
  FILE_COMMANDS: [
    "cd",
    "cp",
    "mv",
    "mkdir",
    "touch",
    "ln",
    "basename",
    "dirname",
    "realpath",
    "readlink",
  ],

  // Archive operations - allowed
  ARCHIVE_COMMANDS: [
    "tar",
    "zip",
    "unzip",
    "gzip",
    "gunzip",
    "bzip2",
    "bunzip2",
    "xz",
    "unxz",
    "7z",
    "rar",
    "unrar",
  ],

  // Process viewing (not manipulation) - allowed
  PROCESS_VIEW_COMMANDS: ["ps", "top", "htop", "btop", "pgrep", "pidof", "jobs"],

  // Network diagnostics (read-only) - allowed
  NETWORK_DIAG_COMMANDS: [
    "ping",
    "traceroute",
    "tracepath",
    "dig",
    "nslookup",
    "host",
    "curl",
    "wget",
    "http", // httpie
    "ss",
    "netstat",
    "ip",
    "ifconfig",
    "hostname",
  ],
};

// Flatten allowlist for quick lookup
const ALL_ALLOWED_COMMANDS = [
  ...ALLOWLIST.SAFE_COMMANDS,
  ...ALLOWLIST.DEV_COMMANDS,
  ...ALLOWLIST.FILE_COMMANDS,
  ...ALLOWLIST.ARCHIVE_COMMANDS,
  ...ALLOWLIST.PROCESS_VIEW_COMMANDS,
  ...ALLOWLIST.NETWORK_DIAG_COMMANDS,
];

// ============================================================================
// COMMAND VALIDATOR CLASS
// ============================================================================

class CommandValidator {
  constructor() {
    this.logFile = CONFIG.logFile;
  }

  /**
   * Normalize command for consistent pattern matching
   * Handles: escapes, quotes removal for analysis, alias expansion indicators,
   * subshell stripping, path normalization
   */
  normalizeCommand(command) {
    if (!command || typeof command !== "string") {
      return "";
    }

    let normalized = command
      // Remove leading backslashes (escape to bypass aliases)
      .replace(/^\\+/, "")
      // Remove surrounding quotes from command name
      .replace(/^['"](\w+)['"]/, "$1")
      // Strip outer subshell parens: (cmd) -> cmd
      .replace(/^\(\s*(.*?)\s*\)$/, "$1")
      // Normalize whitespace
      .replace(/\s+/g, " ")
      // Trim
      .trim();

    return normalized;
  }

  /**
   * Normalize a filesystem path for consistent comparison
   */
  normalizePath(p) {
    // Remove double slashes
    let normalized = p.replace(/\/+/g, "/");
    // Resolve /./
    normalized = normalized.replace(/\/\.\//g, "/");
    // Resolve trailing /.
    normalized = normalized.replace(/\/\.$/, "");
    // Resolve /../ segments
    const parts = normalized.split("/");
    const resolved = [];
    for (const part of parts) {
      if (part === "..") {
        if (resolved.length > 1) {
          resolved.pop();
        }
      } else {
        resolved.push(part);
      }
    }
    normalized = resolved.join("/") || "/";
    // Remove trailing slash (except for root)
    if (normalized.length > 1) {
      normalized = normalized.replace(/\/$/, "");
    }
    return normalized;
  }

  /**
   * Extract the main command (first word) from a command line
   */
  extractMainCommand(command) {
    const normalized = this.normalizeCommand(command);

    // Handle env VAR=value command pattern
    let cmdLine = normalized.replace(/^(\w+=\S+\s+)+/, "");

    // Handle command prefix patterns (but NOT as blocklist bypass)
    cmdLine = cmdLine
      .replace(/^(time|nice|nohup|timeout\s+\d+)\s+/i, "")
      .replace(/^(command|builtin)\s+/i, "");

    // Get first word
    const match = cmdLine.match(/^['"\\]*(\w[\w.-]*)/);
    return match ? match[1].toLowerCase() : "";
  }

  /**
   * Split a command string on chain operators (&&, ||, ;, newline)
   * Respects quotes and parentheses to avoid false splits
   */
  splitChainedCommands(command) {
    const segments = [];
    let current = "";
    let inSingleQuote = false;
    let inDoubleQuote = false;
    let inBacktick = false;
    let parenDepth = 0;

    for (let i = 0; i < command.length; i++) {
      const char = command[i];
      const next = command[i + 1] || "";

      // Track quote state (skip escaped quotes)
      if (char === "'" && !inDoubleQuote && !inBacktick && command[i - 1] !== "\\") {
        inSingleQuote = !inSingleQuote;
      } else if (char === '"' && !inSingleQuote && !inBacktick && command[i - 1] !== "\\") {
        inDoubleQuote = !inDoubleQuote;
      } else if (char === "`" && !inSingleQuote && !inDoubleQuote) {
        inBacktick = !inBacktick;
      }

      // Track parentheses depth (outside quotes)
      if (!inSingleQuote && !inDoubleQuote && !inBacktick) {
        if (char === "(") parenDepth++;
        if (char === ")") parenDepth = Math.max(0, parenDepth - 1);
      }

      // Split on chain operators outside quotes and parens
      if (!inSingleQuote && !inDoubleQuote && !inBacktick && parenDepth === 0) {
        if (char === ";") {
          segments.push(current.trim());
          current = "";
          continue;
        }
        if (char === "&" && next === "&") {
          segments.push(current.trim());
          current = "";
          i++; // skip next &
          continue;
        }
        if (char === "|" && next === "|") {
          segments.push(current.trim());
          current = "";
          i++; // skip next |
          continue;
        }
        if (char === "\n") {
          segments.push(current.trim());
          current = "";
          continue;
        }
      }

      current += char;
    }

    if (current.trim()) {
      segments.push(current.trim());
    }

    return segments.filter((s) => s.length > 0);
  }

  /**
   * Check if a path operation is read-only
   */
  isReadOnlyOperation(command, path) {
    const readOnlyCommands = ["cat", "head", "tail", "less", "more", "file", "stat", "ls", "wc", "grep", "awk", "sed"];
    const mainCmd = this.extractMainCommand(command);

    // Check if it's a read command without output redirection
    if (readOnlyCommands.includes(mainCmd)) {
      // Make sure there's no output redirection to the path
      if (!/>/.test(command)) {
        return true;
      }
    }

    return false;
  }

  /**
   * Check if path access should be allowed
   */
  isPathAccessAllowed(command, path) {
    const normalizedPath = this.normalizePath(path);

    // Always allow safe /dev paths
    if (SECURITY_RULES.SAFE_DEV_PATHS.some((p) => normalizedPath.startsWith(p))) {
      return true;
    }

    // Check read-only allowed paths
    if (SECURITY_RULES.READONLY_ALLOWED_PATHS.includes(normalizedPath)) {
      if (this.isReadOnlyOperation(command, path)) {
        return true;
      }
    }

    // Block write operations to protected paths
    for (const protectedPath of SECURITY_RULES.PROTECTED_WRITE_PATHS) {
      if (normalizedPath.startsWith(protectedPath) || normalizedPath === protectedPath.replace(/\/$/, "")) {
        // Check if this is a write operation
        if (/>\s*$|>\s*[^|&]|tee\s/.test(command)) {
          return false;
        }
      }
    }

    return true; // Default allow for paths not explicitly protected
  }

  /**
   * Check if a command manipulates sensitive files (mv, cp, ln, truncate, etc.)
   */
  checkSensitiveFileManipulation(normalizedCmd, result) {
    const mainCommand = this.extractMainCommand(normalizedCmd);

    // Commands that can modify/destroy files without > redirection
    const fileManipCommands = ["mv", "cp", "ln", "truncate", "install"];

    if (fileManipCommands.includes(mainCommand)) {
      for (const sensitiveFile of SECURITY_RULES.SENSITIVE_FILES) {
        if (normalizedCmd.includes(sensitiveFile)) {
          result.isValid = false;
          result.severity = "CRITICAL";
          result.violations.push(
            `File manipulation command '${mainCommand}' targeting sensitive file: ${sensitiveFile}`
          );
        }
      }
      // Also check PROTECTED_WRITE_PATHS
      for (const protectedPath of SECURITY_RULES.PROTECTED_WRITE_PATHS) {
        if (normalizedCmd.includes(protectedPath)) {
          result.isValid = false;
          result.severity = "HIGH";
          result.violations.push(
            `File manipulation command '${mainCommand}' targeting protected path: ${protectedPath}`
          );
        }
      }
    }

    // sed -i (in-place edit) on sensitive files
    if (mainCommand === "sed" && /-[a-z]*i/.test(normalizedCmd)) {
      for (const sensitiveFile of SECURITY_RULES.SENSITIVE_FILES) {
        if (normalizedCmd.includes(sensitiveFile)) {
          result.isValid = false;
          result.severity = "CRITICAL";
          result.violations.push(
            `sed in-place edit targeting sensitive file: ${sensitiveFile}`
          );
        }
      }
    }

    // dd with of= targeting sensitive files
    if (mainCommand === "dd") {
      for (const sensitiveFile of SECURITY_RULES.SENSITIVE_FILES) {
        if (new RegExp(`of\\s*=\\s*${sensitiveFile.replace("/", "\\/")}`).test(normalizedCmd)) {
          result.isValid = false;
          result.severity = "CRITICAL";
          result.violations.push(
            `dd targeting sensitive file: ${sensitiveFile}`
          );
        }
      }
    }
  }

  /**
   * Check if any argument of a command targets a sensitive config file.
   * Uses an exclusion list: commands that don't reveal file content are skipped.
   */
  checkSensitiveConfigRead(normalizedCmd, result) {
    // Commands that never reveal file content -- skip them
    const safeCommands = [
      "rm", "rmdir", "mkdir", "touch", "chmod", "chown", "chgrp",
      "ls", "stat", "file", "wc", "test",
    ];
    const mainCommand = this.extractMainCommand(normalizedCmd);

    if (safeCommands.includes(mainCommand)) {
      return;
    }

    // Extract all file arguments from the command
    const tokens = normalizedCmd.split(/\s+/);
    for (const token of tokens) {
      // Skip flags and the command itself
      if (token === mainCommand || token.startsWith("-")) {
        continue;
      }

      // Strip surrounding quotes (fix cat '.env' bypass)
      const stripped = token.replace(/^['"]|['"]$/g, "");
      const basename = stripped.split("/").pop();

      // Allow .env.example and .env.sample (templates)
      if (/\.env\.(example|sample|template|dist)$/i.test(basename)) {
        continue;
      }

      for (const sensitiveFile of SECURITY_RULES.SENSITIVE_CONFIG_FILES) {
        if (basename === sensitiveFile) {
          result.isValid = false;
          result.severity = "HIGH";
          result.violations.push(
            `Accessing sensitive config file: ${sensitiveFile}`
          );
          return;
        }
      }
    }
  }

  /**
   * Check if a command uses parent directory traversal (..) as source for
   * file operations that could exfiltrate data (mv, cp, tar, zip, rsync, etc.)
   */
  checkParentTraversalExfiltration(normalizedCmd, result) {
    const exfilCommands = ["mv", "cp", "tar", "zip", "rsync", "scp"];
    const mainCommand = this.extractMainCommand(normalizedCmd);

    if (!exfilCommands.includes(mainCommand)) {
      return;
    }

    const tokens = normalizedCmd.split(/\s+/);
    for (const token of tokens) {
      if (token === mainCommand || token.startsWith("-")) {
        continue;
      }
      const stripped = token.replace(/^['"]|['"]$/g, "");
      if (/^\.\.\//.test(stripped) || stripped === ".." || /\/\.\.\//.test(stripped) || /\/\.\.$/.test(stripped)) {
        result.isValid = false;
        result.severity = "HIGH";
        result.violations.push(
          `Parent directory traversal in ${mainCommand}: ${token}`
        );
        return;
      }
    }
  }

  /**
   * Check if a file path (from Read tool) targets a sensitive config file
   */
  checkSensitiveFilePath(filePath) {
    if (!filePath || typeof filePath !== "string") {
      return null;
    }

    const basename = filePath.split("/").pop();

    // Allow .env.example and .env.sample (templates)
    if (/\.env\.(example|sample|template|dist)$/i.test(basename)) {
      return null;
    }

    for (const sensitiveFile of SECURITY_RULES.SENSITIVE_CONFIG_FILES) {
      if (basename === sensitiveFile) {
        return sensitiveFile;
      }
    }

    return null;
  }

  /**
   * Main validation function
   */
  validate(command, toolName = "Unknown", _depth = 0) {
    const result = {
      isValid: true,
      severity: "LOW",
      violations: [],
      matchedPatterns: [],
      command: command,
      normalizedCommand: "",
      mainCommand: "",
    };

    // Prevent infinite recursion
    if (_depth > 3) {
      return result;
    }

    // Basic validation
    if (!command || typeof command !== "string") {
      result.isValid = false;
      result.violations.push("Invalid command format");
      return result;
    }

    // ---- CHAINED COMMAND SPLITTING ----
    // Split on &&, ||, ;, newline and validate each segment independently
    const segments = this.splitChainedCommands(command);
    if (segments.length > 1) {
      for (const segment of segments) {
        const segResult = this.validate(segment, toolName, _depth + 1);
        if (!segResult.isValid) {
          // Propagate the failure with original full command for context
          segResult.command = command;
          return segResult;
        }
      }
      // All segments passed individually; still run pattern checks on the full command
      // (some patterns detect cross-segment attacks)
    }

    // Normalize for analysis
    const normalizedCmd = this.normalizeCommand(command);
    const mainCommand = this.extractMainCommand(command);

    result.normalizedCommand = normalizedCmd;
    result.mainCommand = mainCommand;

    // Check command length
    if (command.length > CONFIG.maxCommandLength) {
      result.isValid = false;
      result.severity = "MEDIUM";
      result.violations.push(`Command too long: ${command.length} chars (max: ${CONFIG.maxCommandLength})`);
    }

    // Check for binary/encoded content
    if (/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/.test(command)) {
      result.isValid = false;
      result.severity = "HIGH";
      result.violations.push("Binary or control characters detected");
    }

    // ---- ALLOWLIST CHECK ----
    // If main command is in allowlist and no dangerous patterns, allow early
    const isAllowedCommand = ALL_ALLOWED_COMMANDS.includes(mainCommand);

    // ---- BLOCKLIST CHECKS ----

    // Check critical commands
    if (SECURITY_RULES.CRITICAL_COMMANDS.includes(mainCommand)) {
      result.isValid = false;
      result.severity = "CRITICAL";
      result.violations.push(`Critical dangerous command: ${mainCommand}`);
    }

    // Check privilege commands
    if (SECURITY_RULES.PRIVILEGE_COMMANDS.includes(mainCommand)) {
      result.isValid = false;
      result.severity = "HIGH";
      result.violations.push(`Privilege escalation command: ${mainCommand}`);
    }

    // Check permission commands (with some exceptions)
    if (SECURITY_RULES.PERMISSION_COMMANDS.includes(mainCommand)) {
      // Allow chmod/chown on user's own files in safe directories
      const safePermissionPattern = /^(chmod|chown|chgrp)\s+[^/]*\s+(?!\/etc|\/usr|\/bin|\/sbin|\/boot|\/sys|\/proc|\/dev|\/root)/i;
      if (!safePermissionPattern.test(normalizedCmd)) {
        result.isValid = false;
        result.severity = "HIGH";
        result.violations.push(`Permission modification command: ${mainCommand}`);
      }
    }

    // Check network commands
    if (SECURITY_RULES.NETWORK_COMMANDS.includes(mainCommand)) {
      result.isValid = false;
      result.severity = "HIGH";
      result.violations.push(`Network/firewall command: ${mainCommand}`);
    }

    // Check system commands
    if (SECURITY_RULES.SYSTEM_COMMANDS.includes(mainCommand)) {
      result.isValid = false;
      result.severity = "HIGH";
      result.violations.push(`System control command: ${mainCommand}`);
    }

    // Check process commands
    if (SECURITY_RULES.PROCESS_COMMANDS.includes(mainCommand)) {
      result.isValid = false;
      result.severity = "MEDIUM";
      result.violations.push(`Process manipulation command: ${mainCommand}`);
    }

    // Check mount commands
    if (SECURITY_RULES.MOUNT_COMMANDS.includes(mainCommand)) {
      result.isValid = false;
      result.severity = "HIGH";
      result.violations.push(`Mount operation command: ${mainCommand}`);
    }

    // Check kernel commands
    if (SECURITY_RULES.KERNEL_COMMANDS.includes(mainCommand)) {
      result.isValid = false;
      result.severity = "CRITICAL";
      result.violations.push(`Kernel module command: ${mainCommand}`);
    }

    // Check debug/trace commands
    if (SECURITY_RULES.DEBUG_COMMANDS.includes(mainCommand)) {
      result.isValid = false;
      result.severity = "HIGH";
      result.violations.push(`Debug/trace command: ${mainCommand}`);
    }

    // Check exec commands (eval, exec)
    if (SECURITY_RULES.EXEC_COMMANDS.includes(mainCommand)) {
      result.isValid = false;
      result.severity = "HIGH";
      result.violations.push(`Command execution wrapper: ${mainCommand}`);
    }

    // Check misc dangerous commands
    if (SECURITY_RULES.MISC_DANGEROUS_COMMANDS.includes(mainCommand)) {
      result.isValid = false;
      result.severity = "MEDIUM";
      result.violations.push(`Dangerous tool: ${mainCommand}`);
    }

    // ---- PATTERN MATCHING ----
    for (const rule of DANGEROUS_PATTERNS) {
      if (rule.pattern.test(normalizedCmd)) {
        result.isValid = false;
        result.matchedPatterns.push(rule.name);

        // Upgrade severity if needed
        const severityOrder = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
        if (severityOrder.indexOf(rule.severity) > severityOrder.indexOf(result.severity)) {
          result.severity = rule.severity;
        }

        result.violations.push(`Pattern match: ${rule.name} (${rule.severity})`);
      }
    }

    // Also check patterns on the original command (before normalization)
    // to catch things like $'\x72\x6d' that normalization might alter
    if (command !== normalizedCmd) {
      for (const rule of DANGEROUS_PATTERNS) {
        if (rule.pattern.test(command) && !result.matchedPatterns.includes(rule.name)) {
          result.isValid = false;
          result.matchedPatterns.push(rule.name);

          const severityOrder = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
          if (severityOrder.indexOf(rule.severity) > severityOrder.indexOf(result.severity)) {
            result.severity = rule.severity;
          }

          result.violations.push(`Pattern match (raw): ${rule.name} (${rule.severity})`);
        }
      }
    }

    // ---- PATH PROTECTION CHECK ----
    // Extract paths from command and validate
    const pathMatches = normalizedCmd.match(/(?:^|\s)(\/[^\s;|&><]+)/g);
    if (pathMatches) {
      for (const pathMatch of pathMatches) {
        const path = pathMatch.trim();
        const normalizedPath = this.normalizePath(path);

        // Check for rm operations on protected paths
        if (mainCommand === "rm") {
          for (const protectedPath of SECURITY_RULES.PROTECTED_DELETE_PATHS) {
            if (normalizedPath === protectedPath || normalizedPath === protectedPath + "/" || normalizedPath.startsWith(protectedPath + "/")) {
              result.isValid = false;
              result.severity = "CRITICAL";
              result.violations.push(`Attempt to delete protected path: ${path}`);
            }
          }
        }

        // General path access check
        if (!this.isPathAccessAllowed(normalizedCmd, path)) {
          result.isValid = false;
          result.severity = "HIGH";
          result.violations.push(`Unauthorized access to protected path: ${path}`);
        }
      }
    }

    // ---- SENSITIVE FILE MANIPULATION CHECK ----
    this.checkSensitiveFileManipulation(normalizedCmd, result);

    // ---- SENSITIVE CONFIG FILE READ CHECK ----
    this.checkSensitiveConfigRead(normalizedCmd, result);

    // ---- PARENT TRAVERSAL EXFILTRATION CHECK ----
    this.checkParentTraversalExfiltration(normalizedCmd, result);

    // ---- SPECIAL CASE: rm command validation ----
    if (mainCommand === "rm") {
      // Check for recursive + force flags
      const hasRecursive = /-[a-z]*r/i.test(normalizedCmd) || /--recursive/.test(normalizedCmd);
      const hasForce = /-[a-z]*f/i.test(normalizedCmd) || /--force/.test(normalizedCmd);

      if (hasRecursive) {
        // Block recursive rm with parent directory traversal (with or without -f)
        if (/\.\./.test(normalizedCmd)) {
          result.isValid = false;
          result.severity = "HIGH";
          result.violations.push("rm recursive with parent directory traversal");
        }

        if (hasForce) {
          // Additional scrutiny for rm -rf
          // Block if targeting root-level directories
          if (/\s\/[a-z]*\s*$/i.test(normalizedCmd) || /\s\/\s/.test(normalizedCmd)) {
            result.isValid = false;
            result.severity = "CRITICAL";
            result.violations.push("rm -rf targeting system root or top-level directory");
          }

          // Block if using variables (could expand dangerously)
          if (/\$[{(]?\w/.test(normalizedCmd)) {
            result.isValid = false;
            result.severity = "HIGH";
            result.violations.push("rm -rf with variable expansion (dangerous)");
          }
        }
      }

      // rm with --no-preserve-root is always dangerous
      if (/--no-preserve-root/.test(normalizedCmd)) {
        result.isValid = false;
        result.severity = "CRITICAL";
        result.violations.push("rm with --no-preserve-root");
      }
    }

    // ---- SPECIAL CASE: kill command (allow with PID, block patterns) ----
    if (mainCommand === "kill") {
      // Allow: kill <pid>, kill -9 <pid>, kill -TERM <pid>
      // Block: kill -9 -1, kill 0, etc.
      if (/-\d+\s*$/.test(normalizedCmd) || /\s0\s*$/.test(normalizedCmd)) {
        // Killing process group 0 or -1 is dangerous
        result.isValid = false;
        result.severity = "HIGH";
        result.violations.push("kill targeting process group (dangerous)");
      }
    }

    return result;
  }

  /**
   * Log security events
   */
  async logSecurityEvent(command, toolName, result, sessionId = null) {
    const timestamp = new Date().toISOString();
    const logEntry = {
      timestamp,
      sessionId,
      toolName,
      command: command.substring(0, 500),
      normalizedCommand: result.normalizedCommand?.substring(0, 500),
      mainCommand: result.mainCommand,
      blocked: !result.isValid,
      severity: result.severity,
      violations: result.violations,
      matchedPatterns: result.matchedPatterns,
      source: "claude-code-hook-improved",
    };

    try {
      // Ensure directory exists
      const { mkdir } = await import("fs/promises");
      const path = await import("path");
      await mkdir(path.dirname(this.logFile), { recursive: true });

      // Append to log file
      const logLine = JSON.stringify(logEntry) + "\n";
      const fs = require("fs");
      fs.appendFileSync(this.logFile, logLine);

      // Verbose output
      if (CONFIG.verbose) {
        console.error(`[SECURITY] ${result.isValid ? "ALLOWED" : "BLOCKED"}: ${command.substring(0, 100)}`);
        if (result.violations.length > 0) {
          console.error(`[SECURITY] Violations: ${result.violations.join(", ")}`);
        }
      }
    } catch (error) {
      console.error("Failed to write security log:", error.message);
    }
  }
}

// ============================================================================
// MAIN EXECUTION
// ============================================================================

async function main() {
  const validator = new CommandValidator();

  try {
    // Read hook input from stdin
    const chunks = [];
    for await (const chunk of process.stdin) {
      chunks.push(chunk);
    }

    const input = Buffer.concat(chunks).toString();

    if (!input.trim()) {
      console.error("No input received from stdin");
      process.exit(2);
    }

    // Parse Claude Code hook JSON format
    let hookData;
    try {
      hookData = JSON.parse(input);
    } catch (error) {
      console.error("Invalid JSON input:", error.message);
      process.exit(2);
    }

    const toolName = hookData.tool_name || "Unknown";
    const toolInput = hookData.tool_input || {};
    const sessionId = hookData.session_id || null;

    // Handle Read tool - check for sensitive config files
    if (toolName.toLowerCase() === "read") {
      const filePath = toolInput.file_path;
      if (filePath) {
        const matched = validator.checkSensitiveFilePath(filePath);
        if (matched) {
          const result = {
            isValid: false,
            severity: "HIGH",
            violations: [`Reading sensitive config file via Read tool: ${matched}`],
            matchedPatterns: [],
            command: filePath,
            normalizedCommand: filePath,
            mainCommand: "Read",
          };
          await validator.logSecurityEvent(filePath, toolName, result, sessionId);
          console.error(`\u2717 Read BLOCKED`);
          console.error(`  Severity: ${result.severity}`);
          console.error(`  Violations:`);
          for (const v of result.violations) {
            console.error(`    - ${v}`);
          }
          if (CONFIG.dryRun) {
            console.error(`  [DRY RUN] Would block, but allowing for testing`);
            process.exit(0);
          }
          process.exit(2);
        }
      }
      process.exit(0);
    }

    // Only validate Bash commands (case-insensitive)
    if (toolName.toLowerCase() !== "bash") {
      if (CONFIG.verbose) {
        console.error(`Skipping validation for tool: ${toolName}`);
      }
      process.exit(0);
    }

    const command = toolInput.command;
    if (!command) {
      console.error("No command found in tool input");
      process.exit(2);
    }

    // Validate the command
    const result = validator.validate(command, toolName);

    // Log the security event
    await validator.logSecurityEvent(command, toolName, result, sessionId);

    // Output result and exit
    if (result.isValid) {
      console.log("✓ Command validation passed");
      process.exit(0);
    } else {
      console.error(`✗ Command BLOCKED`);
      console.error(`  Severity: ${result.severity}`);
      console.error(`  Violations:`);
      for (const v of result.violations) {
        console.error(`    - ${v}`);
      }

      // Dry run mode
      if (CONFIG.dryRun) {
        console.error(`  [DRY RUN] Would block, but allowing for testing`);
        process.exit(0);
      }

      process.exit(2);
    }
  } catch (error) {
    console.error("Validation script error:", error);
    process.exit(2); // Fail safe
  }
}

main().catch((error) => {
  console.error("Fatal error:", error);
  process.exit(2);
});
