import fs from "node:fs";
import path from "node:path";
import { ruleError } from "../errors.mjs";

const MAX_DEPTH = 64;

const RESERVED_KEYWORDS = new Set([
  "if",
  "then",
  "elif",
  "else",
  "fi",
  "for",
  "while",
  "until",
  "do",
  "done",
  "case",
  "esac",
  "select",
  "function",
  "coproc",
  "{",
  "}",
  "in",
]);

const SHELL_NAMES = new Set(["sh", "bash", "dash", "zsh", "ksh", "mksh"]);
const PACKAGE_MANAGER_NAMES = new Set(["npm", "npx", "yarn", "pnpm", "bun", "bunx"]);
const DIRECT_TEST_TOOLS = new Set(["vitest", "tsc", "playwright"]);
const RUNNER_REQUIRED_TOOLS = new Set(["pytest", "gradle", "gradlew", "mvn", "mvnw"]);
const DEFAULT_FORBID = ["substitution", "compound", "eval", "git-stash"];

const NPM_READONLY_COMMANDS = new Set([
  "list",
  "ls",
  "ll",
  "la",
  "why",
  "explain",
  "outdated",
  "audit",
  "config",
  "root",
  "bin",
  "view",
  "info",
  "show",
  "search",
  "help",
  "version",
  "prefix",
]);

const NPM_RUNNER_COMMANDS = new Map([
  ["install", "install"],
  ["i", "install"],
  ["in", "install"],
  ["ins", "install"],
  ["inst", "install"],
  ["insta", "install"],
  ["instal", "install"],
  ["isnt", "install"],
  ["isnta", "install"],
  ["isntal", "install"],
  ["isntall", "install"],
  ["add", "add"],
  ["remove", "uninstall"],
  ["rm", "uninstall"],
  ["r", "uninstall"],
  ["un", "uninstall"],
  ["uninstall", "uninstall"],
  ["update", "update"],
  ["up", "update"],
  ["upgrade", "update"],
  ["ci", "ci"],
  ["clean-install", "ci"],
  ["ic", "ci"],
  ["install-clean", "ci"],
  ["isntall-clean", "ci"],
  ["link", "link"],
  ["unlink", "unlink"],
  ["dedupe", "dedupe"],
  ["prune", "prune"],
  ["fetch", "fetch"],
  ["rebuild", "rebuild"],
  ["patch", "patch"],
]);

const NPM_VALUE_OPTIONS = new Set([
  "--prefix",
  "--loglevel",
  "--registry",
  "--cache",
  "--userconfig",
  "--globalconfig",
  "--tag",
  "--workspace",
  "-w",
  "--omit",
  "--include",
  "--save-prefix",
  "--install-strategy",
  "--fetch-retries",
  "--fetch-timeout",
  "--fetch-retry-mintimeout",
  "--fetch-retry-maxtimeout",
  "--fetch-retry-factor",
  "--maxsockets",
  "--script-shell",
  "--location",
  "--scope",
  "--access",
  "--otp",
  "--auth-type",
  "--proxy",
  "--https-proxy",
  "--ca",
  "--cafile",
  "--cpu",
  "--os",
  "--libc",
  "--before",
  "--audit-level",
]);

const PNPM_RUNNER_COMMAND_MAP = new Map([
  ["install", "install"],
  ["i", "install"],
  ["add", "add"],
  ["remove", "uninstall"],
  ["rm", "uninstall"],
  ["uninstall", "uninstall"],
  ["update", "update"],
  ["up", "update"],
  ["upgrade", "update"],
  ["link", "link"],
  ["unlink", "unlink"],
  ["dedupe", "dedupe"],
  ["prune", "prune"],
  ["fetch", "fetch"],
  ["rebuild", "rebuild"],
  ["patch", "patch"],
  ["import", "import"],
  ["setup", "setup"],
]);

const PNPM_RUNNER_COMMANDS = new Set([
  "install",
  "i",
  "add",
  "remove",
  "rm",
  "uninstall",
  "update",
  "up",
  "upgrade",
  "link",
  "unlink",
  "dedupe",
  "prune",
  "fetch",
  "rebuild",
  "patch",
  "import",
  "setup",
  "exec",
  "x",
  "dlx",
  "create",
  "init",
]);

const PNPM_READONLY_COMMANDS = new Set([
  "list",
  "ls",
  "why",
  "outdated",
  "audit",
  "config",
  "root",
  "bin",
  "store",
  "view",
  "info",
  "search",
  "licenses",
  "help",
  "version",
]);

const PNPM_VALUE_OPTIONS = new Set([
  "--filter",
  "-F",
  "--reporter",
  "--loglevel",
  "--registry",
  "--store-dir",
  "--virtual-store-dir",
  "--global-dir",
  "--state-dir",
  "--cache-dir",
  "--workspace-concurrency",
  "--network-concurrency",
  "--fetch-retries",
  "--fetch-retry-factor",
  "--fetch-retry-mintimeout",
  "--fetch-retry-maxtimeout",
  "--fetch-timeout",
  "--user-agent",
  "--tag",
  "--config",
]);

const NPM_DIR_OPTIONS = new Set(["--prefix", "--dir", "-C"]);
const PNPM_DIR_OPTIONS = new Set(["--dir", "-C"]);
const GENERIC_DIR_OPTIONS = new Set(["--prefix", "--dir", "-C", "--cwd"]);

const PIP_INSTALL_COMMANDS = new Set(["install", "uninstall", "download", "wheel"]);
const PIP_VALUE_OPTIONS = new Set([
  "--log",
  "--proxy",
  "--cache-dir",
  "--python",
  "--timeout",
  "--retries",
  "--index-url",
  "--extra-index-url",
]);

const GIT_LONG_VALUE_OPTIONS = new Set([
  "--git-dir",
  "--work-tree",
  "--namespace",
  "--config-env",
  "--super-prefix",
  "--exec-path",
]);

const NODE_TEST_VALUE_OPTIONS = new Set([
  "--test-reporter",
  "--test-reporter-destination",
  "--test-name-pattern",
  "--test-skip-pattern",
  "--test-concurrency",
  "--test-timeout",
  "--test-shard",
]);

const NODE_VALUE_OPTIONS = new Set([
  "-e",
  "--eval",
  "-p",
  "--print",
  "-r",
  "--require",
  "--import",
  "--loader",
  "--experimental-loader",
  "-C",
  "--conditions",
  "--title",
  "--env-file",
  "--input-type",
  "--watch-path",
  "--max-old-space-size",
  "--max-semi-space-size",
  "--stack-size",
  "--cpu-prof-dir",
  "--heap-prof-dir",
  "--diagnostic-dir",
  "--redirect-warnings",
  "--openssl-config",
  "--icu-data-dir",
  "--snapshot-blob",
  ...NODE_TEST_VALUE_OPTIONS,
]);

const VITE_VALUE_OPTIONS = new Set([
  "-c",
  "--config",
  "--root",
  "--base",
  "--mode",
  "--logLevel",
  "--host",
  "--port",
  "--strictPort",
  "--open",
  "--cors",
  "--debug",
  "--filter",
  "--outDir",
  "--assetsDir",
  "--sourcemap",
  "--minify",
  "--target",
  "--lib",
]);

const XARGS_VALUE_OPTIONS = new Set([
  "-a",
  "--arg-file",
  "-d",
  "--delimiter",
  "-E",
  "--eof",
  "-I",
  "--replace",
  "-L",
  "--max-lines",
  "-n",
  "--max-args",
  "-P",
  "--max-procs",
  "-s",
  "--max-chars",
  "--process-slot-var",
]);

function fail(rule, detail) {
  throw ruleError(rule, detail);
}

function nextCtx(ctx) {
  return { ...ctx, depth: ctx.depth + 1 };
}

function forbidSubstitution(ctx) {
  return ctx.forbid.has("substitution");
}

function forbidCompound(ctx) {
  return ctx.forbid.has("compound");
}

function forbidEval(ctx) {
  return ctx.forbid.has("eval");
}

function forbidGitStash(ctx) {
  return ctx.forbid.has("git-stash");
}

function commandsConfig(ctx) {
  return ctx.commands ?? {};
}

function commandsEnabled(ctx) {
  return commandsConfig(ctx).enabled !== false;
}

function runnerConfig(ctx) {
  const runner = commandsConfig(ctx).runner;
  if (!runner || runner.enabled === false) return null;
  return runner;
}

function runnerActive(ctx) {
  return commandsEnabled(ctx) && runnerConfig(ctx) !== null;
}

function requireRunner(ctx) {
  return runnerActive(ctx) && !ctx.inRunner;
}

function packageDirPath(ctx) {
  const configured = commandsConfig(ctx).packageDir;
  return path.resolve(ctx.rootReal, typeof configured === "string" && configured.length > 0 ? configured : ".");
}

function runnerActiveForPackage(ctx, directory) {
  const runner = runnerConfig(ctx);
  if (runner === null) return false;
  const packageDirs = Array.isArray(runner.packageDirs) ? runner.packageDirs : [];
  return packageDirs.some((entry) => path.resolve(ctx.rootReal, entry) === directory);
}

function managerToken(token) {
  return baseName(token).split("@")[0];
}

function managerPrefixTokenMatches(arg, token) {
  // The "--" separator must match literally: baseName strips "./" from
  // "./--" and the "@" split turns "--@x" into "--", so relying on
  // managerToken alone would let those bypass a configured ["yarn", "--"].
  if (token === "--") return arg === "--";
  return managerToken(arg) === managerToken(token);
}

function isPathLikeRunnerToken(token) {
  return typeof token === "string" && (token.includes("/") || token.includes("\\") || /\.(?:mjs|cjs|js)$/i.test(token));
}

function runnerPrefixCore(prefix) {
  if (!Array.isArray(prefix)) return [];
  const core = prefix.slice();
  while (core.length > 0 && core[core.length - 1] === "--") core.pop();
  return core;
}

function configuredRunnerScripts(ctx) {
  const runner = runnerConfig(ctx);
  if (runner === null) return [];
  const scripts = [];
  for (const prefix of Array.isArray(runner.commands) ? runner.commands : []) {
    const core = runnerPrefixCore(prefix);
    for (const token of core) {
      if (!isPathLikeRunnerToken(token)) continue;
      const basename = baseName(token);
      if (!scripts.some((entry) => entry.token === token)) {
        scripts.push({ token, basename });
      }
    }
  }
  return scripts;
}

function isWithin(rootReal, target) {
  const relative = path.relative(rootReal, target);
  return relative === "" || (relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
}

function physicalPath(cwd, target) {
  // Preserve ".." until the filesystem has resolved any preceding symlink.
  return fs.realpathSync.native(path.isAbsolute(target) ? target : `${cwd}${path.sep}${target}`);
}

function resolveInsideDir(target, baseCwd, ctx) {
  if (typeof target !== "string" || target.length === 0) fail("SHELL_WORKDIR_INVALID");
  const resolved = path.resolve(baseCwd, target);
  if (ctx.confineToRoot && !isWithin(ctx.rootReal, resolved)) fail("SHELL_WORKDIR_OUTSIDE_ROOT");
  let real;
  try {
    real = physicalPath(baseCwd, target);
  } catch {
    fail("SHELL_WORKDIR_INVALID");
  }
  let stat;
  try {
    stat = fs.statSync(real);
  } catch {
    fail("SHELL_WORKDIR_INVALID");
  }
  if (!stat.isDirectory()) fail("SHELL_WORKDIR_INVALID");
  if (ctx.confineToRoot && !isWithin(ctx.rootReal, real)) fail("SHELL_WORKDIR_OUTSIDE_ROOT");
  return real;
}

function worktreeCandidate(root, dir, worktreeDir) {
  const relative = path.relative(root, dir);
  if (
    relative === "" ||
    relative === ".." ||
    relative.startsWith(`..${path.sep}`) ||
    path.isAbsolute(relative)
  ) {
    return null;
  }
  const prefix = String(worktreeDir)
    .split("/")
    .filter((segment) => segment.length > 0);
  const parts = relative.split(path.sep);
  if (prefix.length === 0 || parts.length <= prefix.length) return null;
  for (let index = 0; index < prefix.length; index += 1) {
    if (parts[index] !== prefix[index]) return null;
  }
  const name = parts[prefix.length];
  if (!name || name === "." || name === "..") return null;
  return path.join(root, ...prefix, name);
}

function readGitPointer(file) {
  const stat = fs.lstatSync(file);
  if (!stat.isFile() || stat.size > 8192) return "";
  return fs.readFileSync(file, "utf8").trimEnd();
}

function checkoutRoot(
  rootReal,
  workdir,
  workdirReal,
  allowRegisteredWorktrees,
  worktreeDir,
) {
  if (!allowRegisteredWorktrees) return rootReal;
  const candidate = worktreeCandidate(rootReal, workdirReal, worktreeDir);
  if (candidate !== worktreeCandidate(rootReal, workdir, worktreeDir)) {
    fail("SHELL_WORKDIR_OUTSIDE_ROOT");
  }
  if (!candidate) return rootReal;

  // Only Git's reciprocal registration can narrow the session root to a linked checkout.
  const gitFile = path.join(candidate, ".git");
  const common = path.join(rootReal, ".git");
  try {
    const pointer = readGitPointer(gitFile);
    if (!pointer.startsWith("gitdir: ")) return rootReal;
    const admin = path.resolve(candidate, pointer.slice("gitdir: ".length));
    if (path.dirname(admin) !== path.join(common, "worktrees") || fs.realpathSync(admin) !== admin) {
      return rootReal;
    }
    const backlink = readGitPointer(path.join(admin, "gitdir"));
    const commonDir = readGitPointer(path.join(admin, "commondir"));
    if (path.resolve(admin, backlink) === gitFile && path.resolve(admin, commonDir) === common) {
      return candidate;
    }
  } catch {
    // Missing or unreadable metadata grants no additional package or runner paths.
  }
  return rootReal;
}

function isAssignment(word) {
  return /^[A-Za-z_][A-Za-z0-9_]*=/.test(word);
}

function baseName(token) {
  return path
    .basename(token)
    .toLowerCase()
    .replace(/\.exe$/, "");
}

function readParenSubstitution(source, openIndex) {
  let depth = 0;
  let index = openIndex;
  let inSingle = false;
  let inDouble = false;
  while (index < source.length) {
    const char = source[index];
    if (inSingle) {
      if (char === "'") inSingle = false;
      index += 1;
      continue;
    }
    if (inDouble) {
      if (char === "\\") {
        index += 2;
        continue;
      }
      if (char === '"') inDouble = false;
      index += 1;
      continue;
    }
    if (char === "'") {
      inSingle = true;
      index += 1;
      continue;
    }
    if (char === '"') {
      inDouble = true;
      index += 1;
      continue;
    }
    if (char === "\\") {
      index += 2;
      continue;
    }
    if (char === "(") depth += 1;
    if (char === ")") {
      depth -= 1;
      if (depth === 0) {
        return { inner: source.slice(openIndex + 1, index), end: index + 1 };
      }
    }
    index += 1;
  }
  return null;
}

function readBacktickSubstitution(source, openIndex) {
  let index = openIndex + 1;
  while (index < source.length) {
    if (source[index] === "\\") {
      index += 2;
      continue;
    }
    if (source[index] === "`") {
      return { inner: source.slice(openIndex + 1, index), end: index + 1 };
    }
    index += 1;
  }
  return null;
}

function tokenize(source, ctx) {
  const tokens = [];
  tokens.substitutions = [];
  const length = source.length;
  let index = 0;
  let word = "";
  let hasWord = false;

  const flush = () => {
    if (hasWord) {
      tokens.push({ type: "word", value: word });
      word = "";
      hasWord = false;
    }
  };
  const append = (value) => {
    word += value;
    hasWord = true;
  };
  const substitutionAllowed = !forbidSubstitution(ctx);
  const compoundAllowed = !forbidCompound(ctx);
  const appendSubstitution = (substitution, start, end) => {
    if (substitution === null) fail("SHELL_SYNTAX_INVALID");
    tokens.substitutions.push(substitution.inner);
    append(source.slice(start, end));
  };
  const isWhitespace = (value) => value === " " || value === "\t" || value === "\r";

  while (index < length) {
    const char = source[index];

    if (isWhitespace(char)) {
      flush();
      index += 1;
      continue;
    }
    if (char === "\n") {
      flush();
      tokens.push({ type: "op", value: ";" });
      index += 1;
      continue;
    }
    if (char === "#" && !hasWord) {
      while (index < length && source[index] !== "\n") index += 1;
      continue;
    }
    if (char === "\\") {
      if (index + 1 >= length) {
        append("\\");
        index += 1;
        continue;
      }
      if (source[index + 1] === "\n") {
        index += 2;
        continue;
      }
      append(source[index + 1]);
      index += 2;
      continue;
    }
    if (char === "'") {
      const end = source.indexOf("'", index + 1);
      if (end === -1) fail("SHELL_SYNTAX_INVALID");
      const content = source.slice(index + 1, end);
      hasWord = true;
      word += content;
      index = end + 1;
      continue;
    }
    if (char === '"') {
      hasWord = true;
      index += 1;
      let closed = false;
      while (index < length) {
        const inner = source[index];
        if (inner === '"') {
          closed = true;
          index += 1;
          break;
        }
        if (inner === "\\") {
          if (index + 1 >= length) fail("SHELL_SYNTAX_INVALID");
          const escaped = source[index + 1];
          if (escaped === "\n") {
            index += 2;
            continue;
          }
          if (escaped === '"' || escaped === "\\" || escaped === "$" || escaped === "`") {
            word += escaped;
          } else {
            word += `\\${escaped}`;
          }
          index += 2;
          continue;
        }
        if (inner === "`") {
          if (!substitutionAllowed) fail("SHELL_COMMAND_SUBSTITUTION_FORBIDDEN");
          const substitution = readBacktickSubstitution(source, index);
          if (substitution === null) fail("SHELL_SYNTAX_INVALID");
          appendSubstitution(substitution, index, substitution.end);
          index = substitution.end;
          continue;
        }
        if (inner === "$" && source[index + 1] === "(") {
          if (!substitutionAllowed) fail("SHELL_COMMAND_SUBSTITUTION_FORBIDDEN");
          const substitution = readParenSubstitution(source, index + 1);
          if (substitution === null) fail("SHELL_SYNTAX_INVALID");
          appendSubstitution(substitution, index, substitution.end);
          index = substitution.end;
          continue;
        }
        if ((inner === "<" || inner === ">") && source[index + 1] === "(") {
          if (!substitutionAllowed) fail("SHELL_COMMAND_SUBSTITUTION_FORBIDDEN");
          const substitution = readParenSubstitution(source, index + 1);
          if (substitution === null) fail("SHELL_SYNTAX_INVALID");
          appendSubstitution(substitution, index, substitution.end);
          index = substitution.end;
          continue;
        }
        word += inner;
        index += 1;
      }
      if (!closed) fail("SHELL_SYNTAX_INVALID");
      continue;
    }
    if (char === "`") {
      if (!substitutionAllowed) fail("SHELL_COMMAND_SUBSTITUTION_FORBIDDEN");
      const substitution = readBacktickSubstitution(source, index);
      if (substitution === null) fail("SHELL_SYNTAX_INVALID");
      appendSubstitution(substitution, index, substitution.end);
      index = substitution.end;
      continue;
    }
    if (char === "$" && source[index + 1] === "(") {
      if (!substitutionAllowed) fail("SHELL_COMMAND_SUBSTITUTION_FORBIDDEN");
      const substitution = readParenSubstitution(source, index + 1);
      if (substitution === null) fail("SHELL_SYNTAX_INVALID");
      appendSubstitution(substitution, index, substitution.end);
      index = substitution.end;
      continue;
    }
    if ((char === "<" || char === ">") && source[index + 1] === "(") {
      if (!substitutionAllowed) fail("SHELL_COMMAND_SUBSTITUTION_FORBIDDEN");
      const substitution = readParenSubstitution(source, index + 1);
      if (substitution === null) fail("SHELL_SYNTAX_INVALID");
      appendSubstitution(substitution, index, substitution.end);
      index = substitution.end;
      continue;
    }
    if (char === "(" || char === ")") {
      if (!compoundAllowed) fail("SHELL_COMPOUND_SYNTAX_FORBIDDEN");
      flush();
      tokens.push({ type: "op", value: ";" });
      index += 1;
      continue;
    }

    if (char === "&") {
      if (source[index + 1] === "&") {
        flush();
        tokens.push({ type: "op", value: "&&" });
        index += 2;
        continue;
      }
      if (source[index + 1] === ">") {
        flush();
        const width = source[index + 2] === ">" ? 3 : 2;
        tokens.push({ type: "redir", needsTarget: true });
        index += width;
        continue;
      }
      flush();
      tokens.push({ type: "op", value: "&" });
      index += 1;
      continue;
    }
    if (char === "|") {
      flush();
      if (source[index + 1] === "|") {
        tokens.push({ type: "op", value: "||" });
        index += 2;
        continue;
      }
      if (source[index + 1] === "&") {
        tokens.push({ type: "op", value: "|&" });
        index += 2;
        continue;
      }
      tokens.push({ type: "op", value: "|" });
      index += 1;
      continue;
    }
    if (char === ";") {
      flush();
      tokens.push({ type: "op", value: ";" });
      index += source[index + 1] === ";" ? 2 : 1;
      continue;
    }
    if (char === ">") {
      flush();
      if (source[index + 1] === ">" || source[index + 1] === "|") {
        tokens.push({ type: "redir", needsTarget: true });
        index += 2;
        continue;
      }
      if (source[index + 1] === "&") {
        let cursor = index + 2;
        if (cursor < length && /[0-9-]/.test(source[cursor])) {
          while (cursor < length && /[0-9-]/.test(source[cursor])) cursor += 1;
          tokens.push({ type: "redir", needsTarget: false });
          index = cursor;
          continue;
        }
        tokens.push({ type: "redir", needsTarget: true });
        index += 2;
        continue;
      }
      tokens.push({ type: "redir", needsTarget: true });
      index += 1;
      continue;
    }
    if (char === "<") {
      flush();
      if (source[index + 1] === "<") {
        if (source[index + 2] === "<") {
          tokens.push({ type: "redir", needsTarget: true });
          index += 3;
          continue;
        }
        if (!compoundAllowed) fail("SHELL_COMPOUND_SYNTAX_FORBIDDEN");
        tokens.push({ type: "redir", needsTarget: true });
        index += 2;
        continue;
      }
      if (source[index + 1] === "&") {
        let cursor = index + 2;
        if (cursor < length && /[0-9-]/.test(source[cursor])) {
          while (cursor < length && /[0-9-]/.test(source[cursor])) cursor += 1;
          tokens.push({ type: "redir", needsTarget: false });
          index = cursor;
          continue;
        }
        tokens.push({ type: "redir", needsTarget: true });
        index += 2;
        continue;
      }
      if (source[index + 1] === ">") {
        tokens.push({ type: "redir", needsTarget: true });
        index += 2;
        continue;
      }
      tokens.push({ type: "redir", needsTarget: true });
      index += 1;
      continue;
    }
    if (!hasWord && char >= "0" && char <= "9") {
      let cursor = index;
      while (cursor < length && source[cursor] >= "0" && source[cursor] <= "9") cursor += 1;
      if (cursor < length && (source[cursor] === "<" || source[cursor] === ">")) {
        index = cursor;
        continue;
      }
    }
    append(char);
    index += 1;
  }
  flush();
  return tokens;
}

function parseTokens(tokens) {
  const pipelines = [];
  let pipeline = [];
  let words = [];
  let hadRedir = false;

  const endSimple = () => {
    if (words.length || hadRedir) pipeline.push({ words });
    words = [];
    hadRedir = false;
  };
  const endPipeline = () => {
    endSimple();
    if (pipeline.length) {
      pipelines.push(pipeline);
      pipeline = [];
    }
  };

  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    if (token.type === "redir") {
      hadRedir = true;
      if (token.needsTarget) {
        const target = tokens[index + 1];
        if (!target || target.type !== "word") fail("SHELL_SYNTAX_INVALID");
        index += 1;
      }
      continue;
    }
    if (token.type === "word") {
      words.push(token.value);
      continue;
    }
    const operator = token.value;
    if (operator === "|" || operator === "|&") {
      if (!words.length && !hadRedir) fail("SHELL_SYNTAX_INVALID");
      endSimple();
      if (index === tokens.length - 1) fail("SHELL_SYNTAX_INVALID");
      continue;
    }
    if (operator === "&&" || operator === "||") {
      if (!words.length && !hadRedir && !pipeline.length) fail("SHELL_SYNTAX_INVALID");
      endPipeline();
      if (index === tokens.length - 1) fail("SHELL_SYNTAX_INVALID");
      continue;
    }
    endPipeline();
  }
  endPipeline();
  return pipelines;
}

function evaluatePipelines(pipelines, startCwd, ctx) {
  let cwd = startCwd;
  for (const pipeline of pipelines) {
    const stageCwd = cwd;
    let nextCwdValue = cwd;
    for (let index = 0; index < pipeline.length; index += 1) {
      const result = checkSimpleWords(pipeline[index].words, stageCwd, ctx);
      if (pipeline.length === 1 && result && result.cd) nextCwdValue = result.cd;
    }
    cwd = nextCwdValue;
  }
  return cwd;
}

function evaluateSubstitutions(tokens, cwd, ctx) {
  for (const inner of tokens.substitutions ?? []) {
    if (typeof inner !== "string" || inner.trim().length === 0) continue;
    const subTokens = tokenize(inner, ctx);
    if (subTokens.length === 0) continue;
    const pipelines = parseTokens(subTokens);
    evaluatePipelines(pipelines, cwd, nextCtx(ctx));
    evaluateSubstitutions(subTokens, cwd, nextCtx(ctx));
  }
}

function handleCd(args, cwd, ctx) {
  let index = 0;
  while (index < args.length) {
    const option = args[index];
    if (option === "--") {
      index += 1;
      break;
    }
    if (option === "-L" || option === "-P") {
      index += 1;
      continue;
    }
    break;
  }
  const rest = args.slice(index);
  if (rest.length !== 1) {
    fail(
      "SHELL_WORKDIR_INVALID",
      "\"cd\" needs exactly one directory argument",
    );
  }
  const target = rest[0];
  if (target === "-" || target.startsWith("-")) {
    fail(
      "SHELL_WORKDIR_INVALID",
      "\"cd\" target must not be \"-\" or an option",
    );
  }
  return { cd: resolveInsideDir(target, cwd, ctx) };
}

function parseGitGlobalOptions(args, cwd, ctx) {
  let index = 1;
  let gitCwd = cwd;
  const workTrees = [];
  while (index < args.length) {
    const token = args[index];
    if (token === "--") {
      index += 1;
      break;
    }
    if (!token.startsWith("-") || token === "-") break;
    if (token.startsWith("--")) {
      const equals = token.indexOf("=");
      const name = equals === -1 ? token : token.slice(0, equals);
      if (GIT_LONG_VALUE_OPTIONS.has(name)) {
        let value;
        if (equals === -1) {
          if (index + 1 >= args.length) fail("SHELL_SYNTAX_INVALID");
          value = args[index + 1];
          index += 2;
        } else {
          value = token.slice(equals + 1);
          index += 1;
        }
        if (name === "--work-tree") workTrees.push(value);
        continue;
      }
      index += 1;
      continue;
    }
    if (token === "-C" || (token.length > 2 && !token.startsWith("-C") && token.endsWith("C"))) {
      if (index + 1 >= args.length) fail("SHELL_SYNTAX_INVALID");
      gitCwd = resolveInsideDir(args[index + 1], gitCwd, ctx);
      index += 2;
      continue;
    }
    if (token.startsWith("-C") && token.length > 2) {
      gitCwd = resolveInsideDir(token.slice(2), gitCwd, ctx);
      index += 1;
      continue;
    }
    if (token === "-c" || (token.length > 2 && !token.startsWith("-c") && token.endsWith("c"))) {
      if (index + 1 >= args.length) fail("SHELL_SYNTAX_INVALID");
      index += 2;
      continue;
    }
    if (token.startsWith("-c") && token.length > 2) {
      index += 1;
      continue;
    }
    index += 1;
  }
  // Git resolves relative work trees after applying all -C options.
  for (const workTree of workTrees) resolveInsideDir(workTree, gitCwd, ctx);
  return { index, cwd: gitCwd };
}

function matchesRunnerPath(script, configuredToken, cwd, ctx) {
  const expected = path.resolve(ctx.rootReal, configuredToken);
  try {
    if (physicalPath(cwd, script) !== expected) return false;
    return fs.statSync(expected).isFile();
  } catch {
    return false;
  }
}

function runnerTokenMatches(arg, token, position, cwd, ctx) {
  if (isPathLikeRunnerToken(token)) return matchesRunnerPath(arg, token, cwd, ctx);
  if (position === 0) return baseName(arg) === baseName(token);
  return arg === token || baseName(arg) === baseName(token);
}

function findRunnerHead(args, cwd, ctx) {
  const runner = runnerConfig(ctx);
  if (runner === null) return null;
  const commands = Array.isArray(runner.commands) ? runner.commands : [];
  for (const prefix of commands) {
    const core = runnerPrefixCore(prefix);
    if (core.length === 0 || args.length < core.length) continue;
    let matched = true;
    for (let index = 0; index < core.length; index += 1) {
      if (!runnerTokenMatches(args[index], core[index], index, cwd, ctx)) {
        matched = false;
        break;
      }
    }
    if (matched) return { coreLength: core.length };
  }
  return null;
}

function checkRunnerAfterHead(args, startIndex, cwd, ctx) {
  if (startIndex >= args.length || args[startIndex] !== "--") {
    fail("SHELL_RUNNER_ARGUMENTS_INVALID");
  }
  const inner = args.slice(startIndex + 1);
  if (inner.length === 0) fail("SHELL_RUNNER_ARGUMENTS_INVALID");
  const runnerCtx = nextCtx({ ...ctx, inRunner: true });
  checkSimpleWords(inner, cwd, runnerCtx);
  return null;
}

function isConfiguredRunnerScriptName(token, ctx) {
  const basename = baseName(token);
  return configuredRunnerScripts(ctx).some((entry) => entry.basename === basename);
}

function matchesConfiguredRunnerScript(token, cwd, ctx) {
  const basename = baseName(token);
  return configuredRunnerScripts(ctx).some(
    (entry) => entry.basename === basename && matchesRunnerPath(token, entry.token, cwd, ctx),
  );
}

function parseNodeArgs(args) {
  let index = 1;
  let testRunner = false;
  while (index < args.length) {
    const token = args[index];
    if (token === "--") {
      index += 1;
      break;
    }
    if (!token.startsWith("-") || token === "-") break;
    if (token === "--test" || token === "--test-only") {
      testRunner = true;
      index += 1;
      continue;
    }
    if (token === "--test-reporter" && index + 1 < args.length) {
      index += 2;
      continue;
    }
    if (NODE_TEST_VALUE_OPTIONS.has(token)) {
      index += 2;
      continue;
    }
    if (NODE_VALUE_OPTIONS.has(token)) {
      index += 2;
      continue;
    }
    if (token.startsWith("--")) {
      index += 1;
      continue;
    }
    if (token.length > 2 && token.startsWith("-") && "eprC".includes(token[1])) {
      index += 1;
      continue;
    }
    index += 1;
  }
  return {
    scriptIndex: index < args.length ? index : -1,
    testRunner,
  };
}

function isViteBuildInvocation(args, startIndex) {
  let index = startIndex;
  while (index < args.length) {
    const token = args[index];
    if (token === "--") {
      index += 1;
      break;
    }
    if (token.startsWith("-")) {
      if (VITE_VALUE_OPTIONS.has(token)) index += 2;
      else index += 1;
      continue;
    }
    return token === "build" || token === "optimize";
  }
  return false;
}

function nodeModulesPackage(script) {
  const segments = script.split(/[\\/]+/).filter((segment) => segment.length > 0);
  const start = segments.indexOf("node_modules");
  if (start === -1 || start + 1 >= segments.length) return null;
  const first = segments[start + 1];
  if (first.startsWith("@") && start + 2 < segments.length) return `${first}/${segments[start + 2]}`;
  return first;
}

function checkNodeInvocation(args, cwd, ctx) {
  if (!runnerActive(ctx)) return null;
  const parsed = parseNodeArgs(args);
  if (parsed.testRunner && !ctx.inRunner) fail("SHELL_RUNNER_REQUIRED");
  if (parsed.scriptIndex === -1) return null;
  const script = args[parsed.scriptIndex];
  if (isConfiguredRunnerScriptName(script, ctx)) {
    if (!matchesConfiguredRunnerScript(script, cwd, ctx)) fail("SHELL_RUNNER_REQUIRED");
    return checkRunnerAfterHead(args, parsed.scriptIndex + 1, cwd, ctx);
  }
  const resolvedScript = path.resolve(cwd, script);
  const packageName = nodeModulesPackage(resolvedScript);
  if (DIRECT_TEST_TOOLS.has(packageName) || packageName === "typescript" || packageName === "@playwright/test") {
    if (!ctx.inRunner) fail("SHELL_RUNNER_REQUIRED");
    return null;
  }
  if (packageName === "vite") {
    if (!ctx.inRunner && isViteBuildInvocation(args, parsed.scriptIndex + 1)) {
      fail("SHELL_RUNNER_REQUIRED");
    }
    return null;
  }
  const base = baseName(resolvedScript);
  if (DIRECT_TEST_TOOLS.has(base) && !ctx.inRunner) fail("SHELL_RUNNER_REQUIRED");
  if (base === "vite" && !ctx.inRunner && isViteBuildInvocation(args, parsed.scriptIndex + 1)) {
    fail("SHELL_RUNNER_REQUIRED");
  }
  if (!ctx.inRunner && /\.(test|spec)\.[cm]?[jt]sx?$/.test(base)) {
    fail("SHELL_RUNNER_REQUIRED");
  }
  return null;
}

function getScriptDefinition(directory, name) {
  try {
    const raw = fs.readFileSync(path.join(directory, "package.json"), "utf8");
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || !parsed.scripts || typeof parsed.scripts !== "object") {
      return null;
    }
    const definition = parsed.scripts[name];
    return typeof definition === "string" ? definition : null;
  } catch {
    return null;
  }
}

function analyzeDeclaredScript(definition, directory, ctx) {
  const tokens = tokenize(definition, ctx);
  const pipelines = parseTokens(tokens);
  const scriptCtx = nextCtx(ctx);
  evaluatePipelines(pipelines, directory, scriptCtx);
  evaluateSubstitutions(tokens, directory, scriptCtx);
}

function isWrappedPackageScript(name, directory, ctx) {
  const definition = getScriptDefinition(directory, name);
  if (definition === null) return false;
  let tokens;
  let pipelines;
  try {
    tokens = tokenize(definition, ctx);
    pipelines = parseTokens(tokens);
  } catch {
    return false;
  }
  if (tokens.some((token) => token.type === "redir")) return false;
  if (pipelines.length !== 1 || pipelines[0].length !== 1) return false;
  const words = pipelines[0][0].words;
  if (words.length === 0) return false;
  const head = findRunnerHead(words, directory, ctx);
  if (head === null) return false;
  try {
    checkRunnerAfterHead(words, head.coreLength, directory, ctx);
    return true;
  } catch {
    return false;
  }
}

function allowedScriptsConfig(ctx) {
  const scripts = commandsConfig(ctx).allowedScripts;
  return Array.isArray(scripts) ? scripts : [];
}

function checkPackageScript(name, directory, ctx) {
  if (!allowedScriptsConfig(ctx).includes(name)) fail("SHELL_RUNNER_REQUIRED");
  if (!runnerActiveForPackage(ctx, directory)) return;
  const runner = runnerConfig(ctx);
  const wrappedScripts = Array.isArray(runner.wrappedScripts) ? runner.wrappedScripts : [];
  if (!wrappedScripts.includes(name)) return;
  if (ctx.inRunner) {
    const definition = getScriptDefinition(directory, name);
    if (definition !== null) analyzeDeclaredScript(definition, directory, ctx);
    return;
  }
  if (isWrappedPackageScript(name, directory, ctx)) return;
  fail("SHELL_RUNNER_REQUIRED");
}

function checkManagerCommand(name, canonicalName, directory, ctx) {
  if (runnerActiveForPackage(ctx, directory) && !ctx.inRunner) {
    fail("SHELL_RUNNER_REQUIRED");
  }
  const allowedScripts = allowedScriptsConfig(ctx);
  if (!allowedScripts.includes(canonicalName) && !allowedScripts.includes(name)) {
    fail("SHELL_RUNNER_REQUIRED");
  }
}

function checkManagerExec(rest, directory, ctx) {
  if (runnerActiveForPackage(ctx, directory) && !ctx.inRunner) {
    fail("SHELL_RUNNER_REQUIRED");
  }
  let execIndex = 0;
  while (execIndex < rest.length && rest[execIndex].startsWith("-")) {
    if (rest[execIndex] === "--") {
      execIndex += 1;
      break;
    }
    if (forbidCompound(ctx)) fail("SHELL_COMPOUND_SYNTAX_FORBIDDEN");
    execIndex += 1;
  }
  if (execIndex < rest.length) checkSimpleWords(rest.slice(execIndex), directory, nextCtx(ctx));
}

function checkManifest(directory) {
  const manifest = fs.lstatSync(path.join(directory, "package.json"), { throwIfNoEntry: false });
  if (manifest && !manifest.isFile()) fail("SHELL_RUNNER_REQUIRED");
}

function assertManagerPackageDir(dirs, cwd, packageDir) {
  const effective = dirs.length === 0 ? [cwd] : dirs;
  if (effective.some((dir) => dir !== packageDir)) {
    fail("SHELL_PACKAGE_MANAGER_WORKDIR_INVALID");
  }
}

function handlePnpm(args, cwd, ctx) {
  const { dirs, commandName, rest } = parseManagerCommand(args, cwd, ctx, PNPM_DIR_OPTIONS, PNPM_VALUE_OPTIONS);
  const packageDir = packageDirPath(ctx);
  assertManagerPackageDir(dirs, cwd, packageDir);
  checkManifest(packageDir);
  if (commandName === null) return null;
  if (PNPM_READONLY_COMMANDS.has(commandName)) return null;
  if (commandName === "exec" || commandName === "x") {
    checkManagerExec(rest, packageDir, ctx);
    return null;
  }
  if (PNPM_RUNNER_COMMAND_MAP.has(commandName)) {
    checkManagerCommand(commandName, PNPM_RUNNER_COMMAND_MAP.get(commandName), packageDir, ctx);
    return null;
  }
  if (PNPM_RUNNER_COMMANDS.has(commandName)) {
    if (runnerActiveForPackage(ctx, packageDir) && !ctx.inRunner) {
      fail("SHELL_RUNNER_REQUIRED");
    }
    return null;
  }
  if (commandName === "run" || commandName === "run-script") {
    if (rest.length === 0) return null;
    checkPackageScript(rest[0], packageDir, ctx);
    return null;
  }
  checkPackageScript(commandName, packageDir, ctx);
  return null;
}

function handleNpm(args, cwd, ctx) {
  const { dirs, commandName, rest } = parseManagerCommand(args, cwd, ctx, NPM_DIR_OPTIONS, NPM_VALUE_OPTIONS);
  const packageDir = packageDirPath(ctx);
  assertManagerPackageDir(dirs, cwd, packageDir);
  checkManifest(packageDir);
  if (commandName === null) return null;
  if (NPM_READONLY_COMMANDS.has(commandName)) return null;
  if (commandName === "exec" || commandName === "x") {
    checkManagerExec(rest, packageDir, ctx);
    return null;
  }
  if (NPM_RUNNER_COMMANDS.has(commandName)) {
    checkManagerCommand(commandName, NPM_RUNNER_COMMANDS.get(commandName), packageDir, ctx);
    return null;
  }
  if (commandName === "run" || commandName === "run-script") {
    if (rest.length === 0) return null;
    checkPackageScript(rest[0], packageDir, ctx);
    return null;
  }
  checkPackageScript(commandName, packageDir, ctx);
  return null;
}

function findManagerPrefix(args, allowedManagers) {
  for (const prefix of allowedManagers) {
    if (!Array.isArray(prefix) || prefix.length === 0) continue;
    if (args.length < prefix.length) continue;
    let matched = true;
    for (let index = 0; index < prefix.length; index += 1) {
      if (!managerPrefixTokenMatches(args[index], prefix[index])) {
        matched = false;
        break;
      }
    }
    if (!matched) continue;
    const manager =
      prefix.length >= 2 && managerToken(prefix[0]) === "corepack"
        ? managerToken(prefix[1])
        : managerToken(prefix[0]);
    return { manager, coreLength: prefix.length };
  }
  return null;
}

function parseManagerCommand(args, cwd, ctx, dirOptions, valueOptions) {
  const dirs = [];
  let commandIndex = -1;
  let afterSeparator = false;
  let index = 0;
  while (index < args.length) {
    const token = args[index];
    if (token === "--") {
      afterSeparator = true;
      index += 1;
      continue;
    }
    if (!afterSeparator && token !== "-" && token.startsWith("-")) {
      const equals = token.indexOf("=");
      const option = equals === -1 ? token : token.slice(0, equals);
      if (dirOptions.has(option)) {
        let value;
        if (equals === -1) {
          if (index + 1 >= args.length) fail("SHELL_SYNTAX_INVALID");
          value = args[index + 1];
          index += 2;
        } else {
          value = token.slice(equals + 1);
          index += 1;
        }
        dirs.push(resolveInsideDir(value, cwd, ctx));
        continue;
      }
      if (dirOptions.has("-C") && token.startsWith("-C") && token.length > 2) {
        let attached = token.slice(2);
        if (attached.startsWith("=")) attached = attached.slice(1);
        dirs.push(resolveInsideDir(attached, cwd, ctx));
        index += 1;
        continue;
      }
      if (valueOptions.has(option)) {
        if (equals === -1) {
          if (index + 1 >= args.length) fail("SHELL_SYNTAX_INVALID");
          index += 2;
        } else {
          index += 1;
        }
        continue;
      }
      index += 1;
      continue;
    }
    if (commandIndex === -1) commandIndex = index;
    index += 1;
  }
  if (commandIndex === -1) {
    return { dirs, commandName: null, rest: [] };
  }
  return {
    dirs,
    commandName: path.basename(args[commandIndex]),
    rest: args.slice(commandIndex + 1),
  };
}

function handleGenericManager(args, cwd, ctx) {
  const { dirs, commandName, rest } = parseManagerCommand(args, cwd, ctx, GENERIC_DIR_OPTIONS, NPM_VALUE_OPTIONS);
  const packageDir = packageDirPath(ctx);
  assertManagerPackageDir(dirs, cwd, packageDir);
  checkManifest(packageDir);
  if (commandName === null) return null;
  if (NPM_READONLY_COMMANDS.has(commandName)) return null;
  if (commandName === "exec" || commandName === "x") {
    checkManagerExec(rest, packageDir, ctx);
    return null;
  }
  if (NPM_RUNNER_COMMANDS.has(commandName)) {
    checkManagerCommand(commandName, NPM_RUNNER_COMMANDS.get(commandName), packageDir, ctx);
    return null;
  }
  if (commandName === "run" || commandName === "run-script") {
    if (rest.length === 0) return null;
    checkPackageScript(rest[0], packageDir, ctx);
    return null;
  }
  checkPackageScript(commandName, packageDir, ctx);
  return null;
}

function dispatchManager(match, args, cwd, ctx) {
  const rest = args.slice(match.coreLength);
  if (match.manager === "npm") return handleNpm(rest, cwd, ctx);
  if (match.manager === "pnpm") return handlePnpm(rest, cwd, ctx);
  return handleGenericManager(rest, cwd, ctx);
}

function checkPipArgs(args, ctx) {
  let index = 0;
  while (index < args.length) {
    const token = args[index];
    if (!token.startsWith("-") || token === "-") break;
    const equals = token.indexOf("=");
    const option = equals === -1 ? token : token.slice(0, equals);
    if (PIP_VALUE_OPTIONS.has(option) && equals === -1) index += 2;
    else index += 1;
  }
  if (index >= args.length) return;
  if (PIP_INSTALL_COMMANDS.has(args[index])) {
    if (requireRunner(ctx)) fail("SHELL_RUNNER_REQUIRED");
  }
}

function checkSetupPy(args, ctx) {
  if (args.length === 0) return;
  if (["install", "develop", "build", "sdist", "bdist_wheel", "test"].includes(args[0])) {
    if (requireRunner(ctx)) fail("SHELL_RUNNER_REQUIRED");
  }
}

function checkPython(args, ctx) {
  let index = 1;
  while (index < args.length) {
    const token = args[index];
    if (token === "-m") {
      if (index + 1 >= args.length) fail("SHELL_SYNTAX_INVALID");
      const moduleName = args[index + 1].toLowerCase();
      const moduleArgs = args.slice(index + 2);
      if (moduleName === "unittest" || moduleName === "pytest" || moduleName === "nose" || moduleName === "nose2") {
        if (requireRunner(ctx)) fail("SHELL_RUNNER_REQUIRED");
        return null;
      }
      if (moduleName === "build") {
        if (requireRunner(ctx)) fail("SHELL_RUNNER_REQUIRED");
        return null;
      }
      if (moduleName === "pip") {
        checkPipArgs(moduleArgs, ctx);
        return null;
      }
      return null;
    }
    if (token.startsWith("-m") && token.length > 2) {
      const moduleName = token.slice(2).toLowerCase();
      const moduleArgs = args.slice(index + 1);
      if (moduleName === "unittest" || moduleName === "pytest" || moduleName === "nose" || moduleName === "nose2") {
        if (requireRunner(ctx)) fail("SHELL_RUNNER_REQUIRED");
        return null;
      }
      if (moduleName === "build") {
        if (requireRunner(ctx)) fail("SHELL_RUNNER_REQUIRED");
        return null;
      }
      if (moduleName === "pip") {
        checkPipArgs(moduleArgs, ctx);
        return null;
      }
      return null;
    }
    if (token === "-c") return null;
    if (token === "-V" || token === "--version" || token === "-h" || token === "--help") return null;
    if (token === "-X" || token === "-W" || token === "-Q") {
      index += 2;
      continue;
    }
    if (token.startsWith("-")) {
      index += 1;
      continue;
    }
    const scriptBase = path.basename(token).toLowerCase();
    if (scriptBase === "setup.py") {
      checkSetupPy(args.slice(index + 1), ctx);
      return null;
    }
    if (requireRunner(ctx) && (/^test_.*\.py$/.test(scriptBase) || /_test\.py$/.test(scriptBase))) {
      fail("SHELL_RUNNER_REQUIRED");
    }
    return null;
  }
  return null;
}

function handleEnv(args, cwd, ctx) {
  let index = 1;
  let innerCwd = cwd;
  while (index < args.length) {
    const token = args[index];
    if (token === "--") {
      index += 1;
      break;
    }
    if (isAssignment(token)) {
      index += 1;
      continue;
    }
    if (
      token === "-" ||
      token === "-i" ||
      token === "--ignore-environment" ||
      token === "-0" ||
      token === "--null" ||
      token === "-v" ||
      token === "--debug"
    ) {
      index += 1;
      continue;
    }
    if (token === "-u" || token === "--unset") {
      if (index + 1 >= args.length) fail("SHELL_SYNTAX_INVALID");
      index += 2;
      continue;
    }
    if (token.startsWith("--unset=")) {
      index += 1;
      continue;
    }
    if (token === "-C" || token === "--chdir") {
      if (index + 1 >= args.length) fail("SHELL_SYNTAX_INVALID");
      innerCwd = resolveInsideDir(args[index + 1], cwd, ctx);
      index += 2;
      continue;
    }
    if (token.startsWith("--chdir=")) {
      innerCwd = resolveInsideDir(token.slice("--chdir=".length), cwd, ctx);
      index += 1;
      continue;
    }
    if (token.startsWith("-C") && token.length > 2) {
      innerCwd = resolveInsideDir(token.slice(2), cwd, ctx);
      index += 1;
      continue;
    }
    if (token === "-S" || token === "--split-string" || token.startsWith("--split-string=")) {
      if (forbidCompound(ctx)) fail("SHELL_COMPOUND_SYNTAX_FORBIDDEN");
      index += 1;
      continue;
    }
    if (token.startsWith("-")) {
      if (forbidCompound(ctx)) fail("SHELL_COMPOUND_SYNTAX_FORBIDDEN");
      index += 1;
      continue;
    }
    break;
  }
  if (index >= args.length) return null;
  return checkSimpleWords(args.slice(index), innerCwd, nextCtx(ctx));
}

function handleCommandWrapper(args, cwd, ctx) {
  let index = 1;
  while (index < args.length && args[index].startsWith("-") && args[index] !== "-") {
    const token = args[index];
    if (token === "--") {
      index += 1;
      break;
    }
    if (token === "-v" || token === "-V") return null;
    if (/^-[p]+$/.test(token)) {
      index += 1;
      continue;
    }
    if (forbidCompound(ctx)) fail("SHELL_COMPOUND_SYNTAX_FORBIDDEN");
    index += 1;
    continue;
  }
  if (index >= args.length) return null;
  return checkSimpleWords(args.slice(index), cwd, nextCtx(ctx));
}

function handleExecWrapper(args, cwd, ctx) {
  let index = 1;
  while (index < args.length && args[index].startsWith("-") && args[index] !== "-") {
    const token = args[index];
    if (token === "--") {
      index += 1;
      break;
    }
    if (token === "-c" || token === "-l" || token === "-cl" || token === "-lc") {
      index += 1;
      continue;
    }
    if (token === "-a") {
      if (index + 1 >= args.length) fail("SHELL_SYNTAX_INVALID");
      index += 2;
      continue;
    }
    if (token.startsWith("-a") && token.length > 2) {
      index += 1;
      continue;
    }
    if (forbidCompound(ctx)) fail("SHELL_COMPOUND_SYNTAX_FORBIDDEN");
    index += 1;
    continue;
  }
  if (index >= args.length) return null;
  return checkSimpleWords(args.slice(index), cwd, nextCtx(ctx));
}

function handleNohupWrapper(args, cwd, ctx) {
  let index = 1;
  if (index < args.length && args[index].startsWith("-")) {
    if (args[index] === "--help" || args[index] === "--version") return null;
    if (args[index] === "--") index += 1;
  }
  if (index >= args.length) return null;
  return checkSimpleWords(args.slice(index), cwd, nextCtx(ctx));
}

function handleSetsidWrapper(args, cwd, ctx) {
  let index = 1;
  while (index < args.length && args[index].startsWith("-") && args[index] !== "-") {
    const token = args[index];
    if (token === "--") {
      index += 1;
      break;
    }
    if (["-c", "-f", "-w", "--ctty", "--fork", "--wait"].includes(token)) {
      index += 1;
      continue;
    }
    if (forbidCompound(ctx)) fail("SHELL_COMPOUND_SYNTAX_FORBIDDEN");
    index += 1;
    continue;
  }
  if (index >= args.length) return null;
  return checkSimpleWords(args.slice(index), cwd, nextCtx(ctx));
}

function handleNiceWrapper(args, cwd, ctx) {
  let index = 1;
  while (index < args.length && args[index].startsWith("-") && args[index] !== "-") {
    const token = args[index];
    if (token === "--") {
      index += 1;
      break;
    }
    if (token === "-n" || token === "--adjustment") {
      if (index + 1 >= args.length) fail("SHELL_SYNTAX_INVALID");
      index += 2;
      continue;
    }
    if (token.startsWith("--adjustment=") || /^-\d+$/.test(token)) {
      index += 1;
      continue;
    }
    if (forbidCompound(ctx)) fail("SHELL_COMPOUND_SYNTAX_FORBIDDEN");
    index += 1;
    continue;
  }
  if (index >= args.length) return null;
  return checkSimpleWords(args.slice(index), cwd, nextCtx(ctx));
}

function handleIoniceWrapper(args, cwd, ctx) {
  let index = 1;
  while (index < args.length && args[index].startsWith("-") && args[index] !== "-") {
    const token = args[index];
    if (token === "--") {
      index += 1;
      break;
    }
    if (token === "-c" || token === "-n") {
      if (index + 1 >= args.length) fail("SHELL_SYNTAX_INVALID");
      index += 2;
      continue;
    }
    if (token === "-t") {
      index += 1;
      continue;
    }
    if (forbidCompound(ctx)) fail("SHELL_COMPOUND_SYNTAX_FORBIDDEN");
    index += 1;
    continue;
  }
  if (index >= args.length) return null;
  return checkSimpleWords(args.slice(index), cwd, nextCtx(ctx));
}

function handleStdbufWrapper(args, cwd, ctx) {
  let index = 1;
  while (index < args.length && args[index].startsWith("-") && args[index] !== "-") {
    const token = args[index];
    if (token === "--") {
      index += 1;
      break;
    }
    if (token === "-i" || token === "-o" || token === "-e") {
      if (index + 1 >= args.length) fail("SHELL_SYNTAX_INVALID");
      index += 2;
      continue;
    }
    if (/^-[ioe].+/.test(token)) {
      index += 1;
      continue;
    }
    if (forbidCompound(ctx)) fail("SHELL_COMPOUND_SYNTAX_FORBIDDEN");
    index += 1;
    continue;
  }
  if (index >= args.length) return null;
  return checkSimpleWords(args.slice(index), cwd, nextCtx(ctx));
}

function handleTimeoutWrapper(args, cwd, ctx) {
  let index = 1;
  while (index < args.length && args[index].startsWith("-") && args[index] !== "-") {
    const token = args[index];
    if (token === "--") {
      index += 1;
      break;
    }
    if (token === "-s" || token === "--signal" || token === "-k" || token === "--kill-after") {
      if (index + 1 >= args.length) fail("SHELL_SYNTAX_INVALID");
      index += 2;
      continue;
    }
    if (
      token.startsWith("--signal=") ||
      token.startsWith("--kill-after=") ||
      token === "--foreground" ||
      token === "--preserve-status" ||
      token === "--verbose" ||
      token === "-v"
    ) {
      index += 1;
      continue;
    }
    if (forbidCompound(ctx)) fail("SHELL_COMPOUND_SYNTAX_FORBIDDEN");
    index += 1;
    continue;
  }
  if (index >= args.length) return null;
  if (args[index] === "--help" || args[index] === "--version") return null;
  index += 1;
  if (index >= args.length) return null;
  return checkSimpleWords(args.slice(index), cwd, nextCtx(ctx));
}

function handleTimeWrapper(args, cwd, ctx) {
  let index = 1;
  while (index < args.length && args[index].startsWith("-") && args[index] !== "-") {
    const token = args[index];
    if (token === "--") {
      index += 1;
      break;
    }
    if (token === "-f" || token === "--format" || token === "-o" || token === "--output") {
      if (index + 1 >= args.length) fail("SHELL_SYNTAX_INVALID");
      index += 2;
      continue;
    }
    if (token === "-p" || token.startsWith("--format=") || token.startsWith("--output=")) {
      index += 1;
      continue;
    }
    if (forbidCompound(ctx)) fail("SHELL_COMPOUND_SYNTAX_FORBIDDEN");
    index += 1;
    continue;
  }
  if (index >= args.length) return null;
  return checkSimpleWords(args.slice(index), cwd, nextCtx(ctx));
}

function handleXargs(args, cwd, ctx) {
  let index = 1;
  while (index < args.length) {
    const token = args[index];
    if (token === "--") {
      index += 1;
      break;
    }
    if (!token.startsWith("-") || token === "-") break;
    const equals = token.indexOf("=");
    const option = equals === -1 ? token : token.slice(0, equals);
    if (
      token === "-0" ||
      token === "--null" ||
      token === "-p" ||
      token === "--interactive" ||
      token === "-t" ||
      token === "--verbose" ||
      token === "-r" ||
      token === "--no-run-if-empty" ||
      token === "-x" ||
      token === "--exit" ||
      token === "-o" ||
      token === "--open-tty" ||
      token === "--show-limits"
    ) {
      index += 1;
      continue;
    }
    if (XARGS_VALUE_OPTIONS.has(option)) {
      if (equals === -1) {
        if (index + 1 >= args.length) fail("SHELL_SYNTAX_INVALID");
        index += 2;
      } else {
        index += 1;
      }
      continue;
    }
    if (/^-[a-zA-Z].+/.test(token) && XARGS_VALUE_OPTIONS.has(token.slice(0, 2))) {
      index += 1;
      continue;
    }
    if (forbidCompound(ctx)) fail("SHELL_COMPOUND_SYNTAX_FORBIDDEN");
    index += 1;
    continue;
  }
  if (index >= args.length) return null;
  return checkSimpleWords(args.slice(index), cwd, nextCtx(ctx));
}

function handleFind(args, cwd, ctx) {
  let index = 1;
  while (index < args.length) {
    const token = args[index];
    if (!["-exec", "-execdir", "-ok", "-okdir"].includes(token)) {
      index += 1;
      continue;
    }
    index += 1;
    const inner = [];
    let terminated = false;
    while (index < args.length) {
      const part = args[index];
      if (part === ";" || part === "+") {
        terminated = true;
        index += 1;
        break;
      }
      inner.push(part);
      index += 1;
    }
    if (!terminated || inner.length === 0) fail("SHELL_SYNTAX_INVALID");
    checkSimpleWords(inner, cwd, nextCtx(ctx));
  }
  return null;
}

function handleShell(args, cwd, ctx) {
  let index = 1;
  let hasCommandFlag = false;
  let readsStdin = false;
  while (index < args.length) {
    const token = args[index];
    if (token === "--") {
      index += 1;
      break;
    }
    if (token === "-o" || token === "+o" || token === "-O" || token === "+O") {
      if (index + 1 >= args.length) fail("SHELL_SYNTAX_INVALID");
      index += 2;
      continue;
    }
    if (token === "--rcfile" || token === "--init-file") {
      if (index + 1 >= args.length) fail("SHELL_SYNTAX_INVALID");
      index += 2;
      continue;
    }
    if (!token.startsWith("-") || token === "-") break;
    if (token.startsWith("--")) {
      index += 1;
      continue;
    }
    if (token.includes("c")) hasCommandFlag = true;
    if (token.includes("s")) readsStdin = true;
    if (token.length > 2 && /[oO]$/.test(token)) {
      if (index + 1 >= args.length) fail("SHELL_SYNTAX_INVALID");
      index += 2;
      continue;
    }
    index += 1;
  }
  if (!hasCommandFlag) {
    if (!readsStdin && index < args.length) checkSimpleWords(args.slice(index), cwd, nextCtx(ctx));
    return null;
  }
  if (index >= args.length) fail("SHELL_SYNTAX_INVALID");
  const script = args[index];
  const tokens = tokenize(script, ctx);
  const pipelines = parseTokens(tokens);
  const shellCtx = nextCtx(ctx);
  evaluatePipelines(pipelines, cwd, shellCtx);
  evaluateSubstitutions(tokens, cwd, shellCtx);
  return null;
}

function checkSimpleWords(words, cwd, ctx) {
  if (ctx.depth > MAX_DEPTH) fail("SHELL_COMPOUND_SYNTAX_FORBIDDEN");
  if (words.length === 0) return null;
  let start = 0;
  while (start < words.length && isAssignment(words[start])) start += 1;
  const args = words.slice(start);
  if (args.length === 0) return null;
  const command = args[0];
  if (command === "cd") return handleCd(args.slice(1), cwd, ctx);
  if (command === "!") {
    if (args.length === 1) fail("SHELL_SYNTAX_INVALID");
    return checkSimpleWords(args.slice(1), cwd, nextCtx(ctx));
  }
  if (RESERVED_KEYWORDS.has(command)) {
    if (forbidCompound(ctx)) fail("SHELL_COMPOUND_SYNTAX_FORBIDDEN");
    const rest = args.slice(1);
    if (["if", "then", "elif", "else", "while", "until", "do", "{"].includes(command) && rest.length > 0) {
      return checkSimpleWords(rest, cwd, nextCtx(ctx));
    }
    return null;
  }

  const base = baseName(command);
  if (base === "env") return handleEnv(args, cwd, ctx);
  if (base === "command") return handleCommandWrapper(args, cwd, ctx);
  if (base === "exec") return handleExecWrapper(args, cwd, ctx);
  if (base === "nohup") return handleNohupWrapper(args, cwd, ctx);
  if (base === "setsid") return handleSetsidWrapper(args, cwd, ctx);
  if (base === "nice") return handleNiceWrapper(args, cwd, ctx);
  if (base === "ionice") return handleIoniceWrapper(args, cwd, ctx);
  if (base === "stdbuf") return handleStdbufWrapper(args, cwd, ctx);
  if (base === "timeout") return handleTimeoutWrapper(args, cwd, ctx);
  if (base === "time") return handleTimeWrapper(args, cwd, ctx);
  if (base === "xargs") return handleXargs(args, cwd, ctx);
  if (base === "find") return handleFind(args, cwd, ctx);
  if (base === "eval") {
    if (forbidEval(ctx)) fail("SHELL_EVAL_FORBIDDEN");
    if (args.length > 1) {
      const script = args.slice(1).join(" ");
      const tokens = tokenize(script, ctx);
      if (tokens.length > 0) {
        const pipelines = parseTokens(tokens);
        const evalCtx = nextCtx(ctx);
        evaluatePipelines(pipelines, cwd, evalCtx);
        evaluateSubstitutions(tokens, cwd, evalCtx);
      }
    }
    return null;
  }
  if (SHELL_NAMES.has(base)) return handleShell(args, cwd, ctx);
  if (base === "git") {
    const parsed = parseGitGlobalOptions(args, cwd, ctx);
    if (
      parsed.index < args.length &&
      args[parsed.index] === "stash" &&
      forbidGitStash(ctx)
    ) {
      fail("SHELL_GIT_STASH_FORBIDDEN");
    }
    return null;
  }

  if (runnerActive(ctx)) {
    const runnerHead = findRunnerHead(args, cwd, ctx);
    if (runnerHead !== null) {
      return checkRunnerAfterHead(args, runnerHead.coreLength, cwd, ctx);
    }
    if (command.includes("/") && isConfiguredRunnerScriptName(command, ctx)) {
      if (!matchesConfiguredRunnerScript(command, cwd, ctx)) fail("SHELL_RUNNER_REQUIRED");
      return checkRunnerAfterHead(args, 1, cwd, ctx);
    }
  }

  if (commandsEnabled(ctx)) {
    const commands = commandsConfig(ctx);
    const forbiddenManagers = Array.isArray(commands.forbiddenManagers)
      ? commands.forbiddenManagers
      : [];
    if (forbiddenManagers.some((name) => String(name).toLowerCase() === base)) {
      fail("SHELL_PACKAGE_MANAGER_FORBIDDEN");
    }
    const allowedManagers = Array.isArray(commands.allowedManagers)
      ? commands.allowedManagers
      : [];
    const managerMatch = findManagerPrefix(args, allowedManagers);
    if (managerMatch !== null) {
      return dispatchManager(managerMatch, args, cwd, ctx);
    }
    if (PACKAGE_MANAGER_NAMES.has(base) || base === "corepack") {
      fail("SHELL_PACKAGE_MANAGER_FORBIDDEN");
    }
  }

  if (base === "node") return checkNodeInvocation(args, cwd, ctx);
  if (/^python(?:\d+(?:\.\d+)*)?$/.test(base)) return checkPython(args, ctx);
  if (/^pip(?:\d+(?:\.\d+)*)?$/.test(base)) {
    checkPipArgs(args.slice(1), ctx);
    return null;
  }
  if (DIRECT_TEST_TOOLS.has(base) || RUNNER_REQUIRED_TOOLS.has(base)) {
    if (requireRunner(ctx)) fail("SHELL_RUNNER_REQUIRED");
    return null;
  }
  if (base === "vite") {
    if (requireRunner(ctx) && isViteBuildInvocation(args, 1)) fail("SHELL_RUNNER_REQUIRED");
    return null;
  }
  return null;
}

/**
 * Reject disallowed structured shell input before execution. Confinement covers
 * recognized working-directory changes, not all file arguments or redirects;
 * privacy checks run separately. This parser is not a full shell interpreter.
 */
export function checkShell(input, root, config) {
  const shellConfig = config?.shell ?? {};
  if (shellConfig.enabled === false) return undefined;
  const requireAbsoluteWorkdir = shellConfig.requireAbsoluteWorkdir !== false;
  const confineToRoot = shellConfig.confineToRoot !== false;
  const allowRegisteredWorktrees = shellConfig.allowRegisteredWorktrees !== false;
  const worktreeDir =
    typeof shellConfig.worktreeDir === "string" && shellConfig.worktreeDir.length > 0
      ? shellConfig.worktreeDir
      : ".worktrees";
  const forbidList = Array.isArray(shellConfig.forbid) ? shellConfig.forbid : DEFAULT_FORBID;
  const commands =
    config?.commands ?? {
      enabled: true,
      packageDir: ".",
      allowedManagers: [],
      forbiddenManagers: [],
      allowedScripts: [],
      runner: null,
    };
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    fail(
      "SHELL_INPUT_INVALID",
      "shell input is not an object",
    );
  }
  if (typeof input.command !== "string") {
    fail(
      "SHELL_INPUT_INVALID",
      "\"command\" is missing or not a string",
    );
  }
  if (typeof root !== "string" || !path.isAbsolute(root)) {
    fail(
      "SHELL_INPUT_INVALID",
      "project root is missing or not absolute",
    );
  }
  if (requireAbsoluteWorkdir) {
    if (input.workdir === undefined || input.workdir === null) {
      fail(
        "SHELL_INPUT_INVALID",
        "\"workdir\" parameter is missing",
      );
    }
    if (typeof input.workdir !== "string") {
      fail(
        "SHELL_INPUT_INVALID",
        "\"workdir\" is not a string",
      );
    }
  } else if (
    input.workdir !== undefined &&
    input.workdir !== null &&
    typeof input.workdir !== "string"
  ) {
    fail(
      "SHELL_INPUT_INVALID",
      "\"workdir\" is not a string",
    );
  }
  const rootProblem = "project root is missing or not a directory";
  let rootReal;
  try {
    rootReal = fs.realpathSync(root);
  } catch {
    fail("SHELL_INPUT_INVALID", rootProblem);
  }
  let rootStat;
  try {
    rootStat = fs.statSync(rootReal);
  } catch {
    fail("SHELL_INPUT_INVALID", rootProblem);
  }
  if (!rootStat.isDirectory()) fail("SHELL_INPUT_INVALID", rootProblem);

  let workdirInput;
  if (requireAbsoluteWorkdir) {
    if (!path.isAbsolute(input.workdir)) {
      fail(
        "SHELL_WORKDIR_INVALID",
        "\"workdir\" must be an absolute path",
      );
    }
    workdirInput = input.workdir;
  } else if (
    input.workdir === undefined ||
    input.workdir === null ||
    input.workdir === ""
  ) {
    workdirInput = rootReal;
  } else if (path.isAbsolute(input.workdir)) {
    workdirInput = input.workdir;
  } else {
    workdirInput = path.resolve(rootReal, input.workdir);
  }
  let workdirReal;
  try {
    workdirReal = fs.realpathSync.native(workdirInput);
  } catch {
    fail(
      "SHELL_WORKDIR_INVALID",
      "\"workdir\" does not exist",
    );
  }
  let workdirStat;
  try {
    workdirStat = fs.statSync(workdirReal);
  } catch {
    fail(
      "SHELL_WORKDIR_INVALID",
      "\"workdir\" cannot be accessed",
    );
  }
  if (!workdirStat.isDirectory()) {
    fail(
      "SHELL_WORKDIR_INVALID",
      "\"workdir\" is not a directory",
    );
  }
  if (confineToRoot && !isWithin(rootReal, workdirReal)) fail("SHELL_WORKDIR_OUTSIDE_ROOT");
  const checkout = checkoutRoot(
    rootReal,
    workdirInput,
    workdirReal,
    allowRegisteredWorktrees,
    worktreeDir,
  );
  const ctx = {
    rootReal: checkout,
    inRunner: false,
    depth: 0,
    forbid: new Set(forbidList),
    confineToRoot,
    shell: shellConfig,
    commands,
  };
  const tokens = tokenize(input.command, ctx);
  if (tokens.length === 0) return undefined;
  const pipelines = parseTokens(tokens);
  evaluatePipelines(pipelines, workdirReal, ctx);
  evaluateSubstitutions(tokens, workdirReal, ctx);
  return undefined;
}
