import { lstatSync, readlinkSync } from "node:fs";
import { basename, isAbsolute, resolve, sep } from "node:path";
import { failRule, ruleError } from "../errors.mjs";
import { globToRegExp } from "../glob.mjs";
import { isLocalHostname, normalizeHost } from "./local-host.mjs";

export const PRIVACY_RULES = Object.freeze({
  sensitivePath: "PRIVACY_SENSITIVE_PATH",
  protectedFile: "PRIVACY_PROTECTED_FILE",
  broadSearch: "PRIVACY_BROAD_SEARCH",
  promptLeak: "PRIVACY_PROMPT_LEAK",
  localHttp: "PRIVACY_LOCAL_HTTP",
});

// Static call-site detail for protected-file blocks caused by shell-glob
// overlap. The generic "file is protected" cause reads like a concrete file
// was named, which confuses callers: the glob itself is the cause.
const PROTECTED_FILE_GLOB_DETAIL = "glob may match a protected file";

function fail(rule, detail) {
  throw ruleError(rule, detail);
}

function asArray(value) {
  return Array.isArray(value) ? value : [];
}

function escapeRegex(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function globAtomAt(pattern, index) {
  const char = pattern[index];
  if (char === "*") return { atom: { kind: "star" }, next: index + 1 };
  if (char === "?") return { atom: { kind: "any" }, next: index + 1 };
  if (char === "[") {
    let cursor = index + 1;
    let negated = false;
    if (pattern[cursor] === "!" || pattern[cursor] === "^") {
      negated = true;
      cursor += 1;
    }
    const chars = new Set();
    let closed = false;
    for (; cursor < pattern.length; cursor += 1) {
      const member = pattern[cursor];
      if (member === "]") {
        closed = true;
        break;
      }
      if (member === "\\") {
        cursor += 1;
        if (cursor >= pattern.length) break;
        chars.add(pattern[cursor].toLowerCase());
        continue;
      }
      chars.add(member.toLowerCase());
    }
    if (!closed) return { atom: { kind: "lit", char: "[" }, next: index + 1 };
    return { atom: { kind: "class", chars, negated }, next: cursor + 1 };
  }
  if (char === "\\") {
    if (index + 1 >= pattern.length) return { atom: { kind: "lit", char: "\\" }, next: index + 1 };
    return { atom: { kind: "lit", char: pattern[index + 1].toLowerCase() }, next: index + 2 };
  }
  return { atom: { kind: "lit", char: char.toLowerCase() }, next: index + 1 };
}

function atomsOverlap(left, right) {
  if (left.kind === "star" || left.kind === "any") return true;
  if (right.kind === "star" || right.kind === "any") return true;
  if (left.kind === "lit" && right.kind === "lit") return left.char === right.char;
  if (left.kind === "lit" && right.kind === "class") {
    return right.negated ? !right.chars.has(left.char) : right.chars.has(left.char);
  }
  if (left.kind === "class" && right.kind === "lit") {
    return left.negated ? !left.chars.has(right.char) : left.chars.has(right.char);
  }
  // Both are character classes. Negated classes match nearly everything, so
  // treat any negated side conservatively as overlapping.
  if (left.negated || right.negated) return true;
  for (const char of left.chars) if (right.chars.has(char)) return true;
  return false;
}

function allStarsFrom(pattern, index) {
  for (; index < pattern.length; index += 1) {
    const char = pattern[index];
    if (char === "*") continue;
    if (char === "\\") {
      index += 1;
      continue;
    }
    return false;
  }
  return true;
}

function isAllStars(pattern) {
  return allStarsFrom(pattern, 0);
}

function globsOverlap(left, right) {
  const memo = new Map();
  function walk(leftIndex, rightIndex, shared) {
    if (leftIndex === left.length && rightIndex === right.length) return shared;
    if (leftIndex === left.length) return allStarsFrom(right, rightIndex) ? shared : false;
    if (rightIndex === right.length) return allStarsFrom(left, leftIndex) ? shared : false;
    const key = (leftIndex * (right.length + 1) + rightIndex) * 2 + (shared ? 1 : 0);
    if (memo.has(key)) return memo.get(key);
    const leftAtom = globAtomAt(left, leftIndex);
    const rightAtom = globAtomAt(right, rightIndex);
    let result = false;
    if (leftAtom.atom.kind === "star") {
      result = walk(leftAtom.next, rightIndex, shared) || walk(leftIndex, rightAtom.next, shared);
    } else if (rightAtom.atom.kind === "star") {
      result = walk(leftIndex, rightAtom.next, shared) || walk(leftAtom.next, rightIndex, shared);
    } else if (atomsOverlap(leftAtom.atom, rightAtom.atom)) {
      // Both are single-character atoms (literal, "?" or class): they pin the
      // same position, so this alignment counts as a shared concrete match.
      result = walk(leftAtom.next, rightAtom.next, true);
    }
    memo.set(key, result);
    return result;
  }
  return walk(0, 0, false);
}

function basenameGlob(pattern) {
  const normalized = pattern.replace(/\\/g, "/");
  const segments = normalized.split("/");
  return segments[segments.length - 1] ?? "";
}

function compileFilePatterns(patterns) {
  const matchers = [];
  for (const pattern of patterns) {
    if (typeof pattern !== "string" || pattern.length === 0) continue;
    let regex;
    try {
      regex = globToRegExp(pattern);
    } catch {
      continue;
    }
    matchers.push({ pattern, regex, basename: basenameGlob(pattern) });
  }
  return matchers;
}

function normalizeOriginString(value) {
  try {
    const parsed = new URL(String(value));
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    if (parsed.origin === "null") return null;
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

function buildPathComponentRegex(components) {
  if (components.length === 0) return null;
  const alternation = [...components]
    .sort((left, right) => right.length - left.length)
    .map(escapeRegex)
    .join("|");
  return new RegExp(`(?:^|[/=:'"\`(\\s])(?:${alternation})(?=$|[/'"\`)\\],;:])`, "i");
}

function createPolicy(config) {
  const privacy =
    config && typeof config === "object" && config.privacy && typeof config.privacy === "object"
      ? config.privacy
      : null;
  const components = asArray(privacy?.blockedPathComponents)
    .filter((component) => typeof component === "string" && component.length > 0)
    .map((component) => component.toLowerCase());
  const blockedFilePatterns = asArray(privacy?.blockedFilePatterns);
  const secrets =
    privacy?.secrets && typeof privacy.secrets === "object" ? privacy.secrets : {};
  const secretsEnabled = secrets.enabled !== false;
  const protectedFiles = secretsEnabled ? asArray(secrets.protectedFiles) : [];
  const localHttp =
    privacy?.localHttp && typeof privacy.localHttp === "object" ? privacy.localHttp : {};
  const allowedOrigins = new Set();
  for (const origin of asArray(localHttp.allowedOrigins)) {
    const normalized = normalizeOriginString(origin);
    if (normalized) allowedOrigins.add(normalized);
  }
  const promptLeak =
    privacy?.promptLeak && typeof privacy.promptLeak === "object" ? privacy.promptLeak : {};

  return {
    pathComponents: new Set(components),
    pathComponentRegex: buildPathComponentRegex(components),
    fileMatchers: compileFilePatterns([...blockedFilePatterns, ...protectedFiles]),
    promptFileMatchers: compileFilePatterns(blockedFilePatterns),
    broadSearchFromRoot: privacy?.broadSearchFromRoot !== false,
    localHttp: {
      enabled: localHttp.enabled !== false,
      allowedOrigins,
    },
    secretsEnabled,
    tokenPatterns: secretsEnabled && secrets.tokenPatterns !== false,
    promptLeakEnabled: promptLeak.enabled !== false,
  };
}

function isWindowsAbsolute(value) {
  return /^[A-Za-z]:[\\/]/.test(value) || /^\\\\/.test(value) || /^\/\/\?/.test(value) || /^\/\/\.\//.test(value);
}

function decodePathText(value) {
  let text = String(value);
  if (text.includes("%")) {
    try {
      text = decodeURIComponent(text);
    } catch {
      /* Keep the original text when percent decoding fails. */
    }
  }
  return text.replace(/^file:\/{2,}/i, "/");
}

function isBlockedPathComponent(component, policy) {
  const lower = String(component).toLowerCase().replace(/[. ]+$/, "");
  return policy.pathComponents.has(lower);
}

function matchesBlockedFile(component, matchers) {
  if (typeof component !== "string" || component.length === 0) return false;
  const trimmed = component.replace(/[. ]+$/, "");
  for (const matcher of matchers) {
    if (matcher.regex.test(component)) return true;
    if (trimmed !== component && matcher.regex.test(trimmed)) return true;
  }
  return false;
}

function ruleForPathText(value, policy) {
  const text = decodePathText(value).replace(/\\/g, "/");
  const components = text.split("/").filter(Boolean);
  for (const component of components) {
    if (isBlockedPathComponent(component, policy)) return PRIVACY_RULES.sensitivePath;
    if (matchesBlockedFile(component, policy.fileMatchers)) return PRIVACY_RULES.protectedFile;
  }
  return null;
}

function shellGlobMatchesProtected(base, matchers, shellExpanded) {
  if (isAllStars(base)) return matchers.length > 0;
  // shellExpanded marks a wildcard that an ordinary shell expands as a
  // pathname argument: unquoted and not in a program-pattern position. POSIX
  // shell expansion never matches a leading "." with a "*" or "**" pattern
  // unless the pattern itself starts with ".", so dotfile-anchored protected
  // patterns cannot be hit by such globs even though the purely lexical
  // overlap check below would consider them overlapping. Everywhere else the
  // conservative overlap check stays in force: quoted patterns are passed to
  // the receiving program, and unmatched patterns are passed through by the
  // shell unchanged, while program matchers such as find -name, grep
  // --include, tar --exclude, and Git pathspecs do match leading dots.
  const globMatchesDotNames = !shellExpanded || !base.startsWith("*");
  for (const matcher of matchers) {
    if (!globMatchesDotNames && matcher.basename.startsWith(".")) continue;
    if (globsOverlap(matcher.basename, base)) return true;
  }
  return false;
}

function tokenSegments(text) {
  return text
    .split(/[/=:'"`(\s,;?&]+/)
    .map((segment) => segment.replace(/[)\]}]+$/g, ""))
    .filter((segment) => segment.length > 0);
}

function ruleForTokenText(value, policy, shellExpanded) {
  if (/^(?:https?|ftp):\/\//i.test(value)) return null;
  const text = decodePathText(value).replace(/\\/g, "/");
  if (policy.pathComponentRegex && policy.pathComponentRegex.test(text)) {
    return PRIVACY_RULES.sensitivePath;
  }
  for (const segment of tokenSegments(text)) {
    if (matchesBlockedFile(segment, policy.fileMatchers)) {
      if (hasMeta(segment)) failRule(PRIVACY_RULES.protectedFile, PROTECTED_FILE_GLOB_DETAIL);
      return PRIVACY_RULES.protectedFile;
    }
    const literal = segment.replace(/[*?{}[\]!$\\]/g, "");
    if (hasMeta(segment) && literal.length > 0 && shellGlobMatchesProtected(segment, policy.fileMatchers, shellExpanded)) {
      failRule(PRIVACY_RULES.protectedFile, PROTECTED_FILE_GLOB_DETAIL);
    }
  }
  return null;
}

function assertSafePath(raw, base, depth = 0, policy) {
  if (typeof raw !== "string" || raw.length === 0) return null;
  const lexicalRule = ruleForPathText(raw, policy);
  if (lexicalRule) fail(lexicalRule);

  const text = raw.replace(/^file:\/{2,}/i, "/");
  if (isWindowsAbsolute(text)) return null;

  const normalized = text.replace(/\\/g, "/");
  const canonical = resolveSymlinks(normalized, base, depth, policy);
  const canonicalRule = ruleForPathText(canonical, policy);
  if (canonicalRule) fail(canonicalRule);
  return canonical;
}

function resolveSymlinks(target, base, depth, policy) {
  const normalized = target.replace(/\\/g, "/");
  const absolute = isAbsolute(normalized);
  const stack = absolute ? [] : resolve(base).split(sep).filter(Boolean);
  const queue = normalized.split("/").filter((component) => component.length > 0);
  let current = stack.length === 0 ? "/" : `/${stack.join("/")}`;
  let expansions = depth;

  while (queue.length > 0) {
    const component = queue.shift();
    if (component === ".") continue;
    if (component === "..") {
      stack.pop();
      current = stack.length === 0 ? "/" : `/${stack.join("/")}`;
      continue;
    }

    stack.push(component);
    current = `/${stack.join("/")}`;
    const currentRule = ruleForPathText(current, policy);
    if (currentRule) fail(currentRule);

    let stats;
    try {
      stats = lstatSync(current);
    } catch {
      continue;
    }
    if (!stats.isSymbolicLink()) continue;

    expansions += 1;
    if (expansions > 40) return current;
    let linkTarget;
    try {
      linkTarget = readlinkSync(current);
    } catch {
      return current;
    }
    const linkRule = ruleForPathText(linkTarget, policy);
    if (linkRule) fail(linkRule);

    const normalizedLink = linkTarget.replace(/\\/g, "/");
    const linkComponents = normalizedLink.split("/").filter((part) => part.length > 0);
    stack.pop();
    if (isAbsolute(normalizedLink)) stack.length = 0;
    current = stack.length === 0 ? "/" : `/${stack.join("/")}`;
    queue.unshift(...linkComponents);
  }
  return current;
}

function isPathRootOrAncestor(target, root) {
  const normalizedTarget = resolve(target);
  const normalizedRoot = resolve(root);
  if (normalizedTarget === normalizedRoot) return true;
  const prefix = normalizedTarget.endsWith(sep) ? normalizedTarget : normalizedTarget + sep;
  return normalizedRoot.startsWith(prefix);
}

function normalizeKey(key) {
  return String(key).toLowerCase().replace(/[-_\s]/g, "");
}

function collectStrings(value, keys, result) {
  if (value === null || value === undefined) return;
  if (typeof value === "string") {
    result.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, keys, result);
    return;
  }
  if (typeof value === "object") {
    const wanted = new Set([...keys].map(normalizeKey));
    for (const [key, nested] of Object.entries(value)) {
      if (wanted.has(normalizeKey(key))) collectStrings(nested, keys, result);
    }
  }
}

function pathInputs(input, keys) {
  const result = [];
  if (typeof input === "string") result.push(input);
  else collectStrings(input, keys, result);
  return result.filter((item) => item.trim().length > 0);
}

function checkPaths(values, base, policy) {
  for (const value of values) assertSafePath(value, base, 0, policy);
}

function firstString(input, keys) {
  if (typeof input === "string") return input;
  if (!input || typeof input !== "object") return null;
  const entries = Object.entries(input);
  for (const key of keys) {
    const wanted = normalizeKey(key);
    for (const [entryKey, value] of entries) {
      if (normalizeKey(entryKey) === wanted && typeof value === "string" && value.length > 0) return value;
    }
  }
  return null;
}

function checkRead(input, root, policy) {
  const paths = pathInputs(input, new Set(["filepath", "file_path", "path", "paths", "file", "files", "filename", "directory", "dir"]));
  checkPaths(paths, root, policy);
}

function checkPatch(input, root, policy) {
  if (typeof input !== "string") {
    const paths = pathInputs(input, new Set(["filepath", "file_path", "path", "paths", "file", "files", "filename"]));
    checkPaths(paths, root, policy);
  }

  const text = typeof input === "string" ? input : firstString(input, ["patchText", "patch_text", "patch", "diff", "input", "content", "text"]);
  if (!text) return;

  const lines = text.split(/\r?\n/);
  const targets = [];
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    const fileHeader = line.match(/^\*\*\* (?:Update|Add|Delete) File:\s*(.+?)\s*$/);
    if (fileHeader) {
      targets.push(fileHeader[1]);
      continue;
    }
    const moveHeader = line.match(/^\*\*\* Move to:\s*(.+?)\s*$/);
    if (moveHeader) {
      targets.push(moveHeader[1]);
      continue;
    }
    const gitHeader = line.match(/^diff --git\s+(.+?)\s+(.+?)\s*$/);
    if (gitHeader) {
      targets.push(stripDiffPrefix(gitHeader[1], "a/"), stripDiffPrefix(gitHeader[2], "b/"));
      continue;
    }
    if (line.startsWith("--- ") && index + 1 < lines.length && lines[index + 1].startsWith("+++ ")) {
      const oldPath = parseDiffHeader(line.slice(4), "a/");
      const newPath = parseDiffHeader(lines[index + 1].slice(4), "b/");
      if (oldPath && oldPath !== "/dev/null") targets.push(oldPath);
      if (newPath && newPath !== "/dev/null") targets.push(newPath);
      index += 1;
    }
  }
  for (const target of targets) {
    const cleaned = target.replace(/^"(.*)"$/, "$1");
    assertSafePath(cleaned, root, 0, policy);
  }
}

function stripDiffPrefix(value, prefix) {
  const cleaned = value.replace(/^"(.*)"$/, "$1");
  return cleaned.startsWith(prefix) ? cleaned.slice(prefix.length) : cleaned;
}

function parseDiffHeader(value, prefix) {
  const withoutTimestamp = value.split("\t")[0].trim();
  if (withoutTimestamp === "/dev/null") return "/dev/null";
  return stripDiffPrefix(withoutTimestamp, prefix);
}

function checkGrep(input, root, policy) {
  const paths = pathInputs(input, new Set(["path", "paths", "filepath", "file_path", "file", "files", "directory", "dir"]));
  if (paths.length === 0 && policy.broadSearchFromRoot) fail(PRIVACY_RULES.broadSearch);
  checkPaths(paths, root, policy);
  for (const item of paths) {
    const absolute = isAbsolute(item) ? resolve(item) : resolve(root, item.replace(/\\/g, "/"));
    const canonical = assertSafePath(item, root, 0, policy) ?? absolute;
    if (policy.broadSearchFromRoot && isPathRootOrAncestor(canonical, root)) {
      fail(PRIVACY_RULES.broadSearch);
    }
  }

  const includeValues = [];
  collectStrings(input, new Set(["include", "includes", "glob", "globs"]), includeValues);
  for (const include of includeValues) {
    const rule = ruleForPathText(include, policy);
    if (rule) fail(rule);
  }
}

function hasMeta(value) {
  return /[*?{}\[\]!$]/.test(value);
}

function checkGlobPattern(pattern, base, root, fromRoot, policy) {
  if (typeof pattern !== "string" || pattern.trim().length === 0) {
    if (fromRoot && policy.broadSearchFromRoot) fail(PRIVACY_RULES.broadSearch);
    return;
  }
  const lexical = ruleForPathText(pattern, policy);
  if (lexical === PRIVACY_RULES.sensitivePath) fail(lexical);

  const normalized = pattern.replace(/\\/g, "/");
  if (isWindowsAbsolute(normalized)) {
    if (lexical === PRIVACY_RULES.protectedFile) fail(lexical);
    return;
  }
  if (isAbsolute(normalized)) {
    const resolvedRoot = resolve(root);
    const segments = normalized.split("/").filter((segment) => segment.length > 0);
    const metaIndex = segments.findIndex(hasMeta);
    const literalSegments = metaIndex === -1 ? segments : segments.slice(0, metaIndex);
    const staticPrefix = literalSegments.length > 0 ? `${sep}${literalSegments.join("/")}` : sep;

    const canonicalPrefix =
      staticPrefix === sep ? staticPrefix : (assertSafePath(staticPrefix, base, 0, policy) ?? resolve(staticPrefix));

    const rootPrefix = resolvedRoot + sep;
    if (canonicalPrefix === resolvedRoot || canonicalPrefix.startsWith(rootPrefix)) {
      const relPrefix = canonicalPrefix === resolvedRoot ? "" : canonicalPrefix.slice(rootPrefix.length);
      const remainder = metaIndex === -1 ? "" : segments.slice(metaIndex).join("/");
      const relPattern = relPrefix && remainder ? `${relPrefix}/${remainder}` : relPrefix || remainder;
      checkGlobPattern(relPattern, resolvedRoot, resolvedRoot, true, policy);
      return;
    }
    if (policy.broadSearchFromRoot && isPathRootOrAncestor(canonicalPrefix, resolvedRoot)) {
      fail(PRIVACY_RULES.broadSearch);
    }
    if (lexical === PRIVACY_RULES.protectedFile) fail(lexical);
    return;
  }

  const segments = normalized.split("/").filter((segment) => segment.length > 0);
  while (segments[0] === ".") segments.shift();
  if (segments.length === 0) {
    if (policy.broadSearchFromRoot) fail(PRIVACY_RULES.broadSearch);
    return;
  }

  const metaIndex = segments.findIndex(hasMeta);
  if (metaIndex !== -1 && segments.slice(metaIndex).includes("..") && policy.broadSearchFromRoot) {
    fail(PRIVACY_RULES.broadSearch);
  }
  const literalSegments = metaIndex === -1 ? segments : segments.slice(0, metaIndex);
  const prefix = literalSegments.join("/");
  if (prefix.length === 0) {
    if (policy.broadSearchFromRoot && isPathRootOrAncestor(base, root)) {
      fail(PRIVACY_RULES.broadSearch);
    }
  } else {
    const canonical = assertSafePath(prefix, base, 0, policy) ?? resolve(base, prefix);
    if (policy.broadSearchFromRoot && isPathRootOrAncestor(canonical, root)) {
      fail(PRIVACY_RULES.broadSearch);
    }
  }
  if (lexical === PRIVACY_RULES.protectedFile) fail(lexical);
}

function checkGlob(input, root, policy) {
  const pattern = typeof input === "string" ? input : firstString(input, ["pattern", "glob", "patterns", "include"]);
  const paths = typeof input === "string" ? [] : pathInputs(input, new Set(["path", "paths", "directory", "dir", "cwd", "workdir"]));
  let base = root;
  let fromRoot = true;
  if (paths.length > 0) {
    checkPaths(paths, root, policy);
    let hasRootPath = false;
    let safeBase = null;
    for (const item of paths) {
      const canonical = assertSafePath(item, root, 0, policy);
      if (canonical && isPathRootOrAncestor(canonical, root)) hasRootPath = true;
      else if (canonical) safeBase = canonical;
    }
    if (hasRootPath) {
      base = root;
      fromRoot = true;
    } else if (safeBase) {
      base = safeBase;
      fromRoot = false;
    }
  }
  if (input && typeof input === "object" && !Array.isArray(input)) {
    for (const [key, value] of Object.entries(input)) {
      if (normalizeKey(key) === "patterns" && Array.isArray(value)) {
        for (const item of value) checkGlobPattern(item, base, root, fromRoot, policy);
        return;
      }
    }
  }
  checkGlobPattern(pattern, base, root, fromRoot, policy);
}

function tokenizeShell(command) {
  const tokens = [];
  let current = "";
  let started = false;
  let shellGlob = false;
  let quote = null;

  const pushWord = () => {
    if (started) {
      tokens.push({ type: "word", value: current, shellGlob });
      shellGlob = false;
      current = "";
      started = false;
    }
  };
  const pushSeparator = (value) => {
    pushWord();
    tokens.push({ type: "sep", value });
  };

  for (let index = 0; index < command.length; index += 1) {
    const char = command[index];
    if (quote === "'") {
      if (char === "'") quote = null;
      else {
        current += char;
        started = true;
      }
      continue;
    }
    if (quote === '"') {
      if (char === '"') {
        quote = null;
        continue;
      }
      if (char === "\\" && index + 1 < command.length && /["\\$`]/.test(command[index + 1])) {
        current += command[index + 1];
        index += 1;
        started = true;
        continue;
      }
      current += char;
      started = true;
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      started = true;
      continue;
    }
    if (char === "#" && !started) {
      while (index < command.length && command[index] !== "\n") index += 1;
      pushSeparator("\n");
      continue;
    }
    if (char === "\\") {
      if (index + 1 < command.length) {
        current += command[index + 1];
        index += 1;
        started = true;
      }
      continue;
    }
    if (/\s/.test(char)) {
      if (char === "\n") pushSeparator("\n");
      else pushWord();
      continue;
    }
    if (";|&()<>".includes(char)) {
      let operator = char;
      if (index + 1 < command.length) {
        const next = command[index + 1];
        if ((char === "&" || char === "|" || char === ">" || char === "<") && next === char) {
          operator += next;
          index += 1;
        }
      }
      pushSeparator(operator);
      continue;
    }
    if ("*?[".includes(char)) shellGlob = true;
    current += char;
    started = true;
  }
  pushWord();
  return tokens;
}

function splitSegments(tokens) {
  const segments = [];
  let current = [];
  let skipRedirectTarget = false;
  for (const token of tokens) {
    if (token.type === "sep") {
      if (/^(?:>>?|<<?|<<<)$/.test(token.value)) {
        if (current.length > 0 && /^\d+$/.test(current[current.length - 1].value)) {
          current.pop();
        }
        skipRedirectTarget = true;
        continue;
      }
      if (current.length > 0) segments.push(current);
      current = [];
      skipRedirectTarget = false;
      continue;
    }
    if (skipRedirectTarget) {
      skipRedirectTarget = false;
      continue;
    }
    current.push(token);
  }
  if (current.length > 0) segments.push(current);
  return segments;
}

function cdTarget(args) {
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
  if (rest.length !== 1) return null;
  const target = rest[0];
  if (target === "-" || target.startsWith("-")) return null;
  return target;
}

function stripWrappers(tokens, baseCwd, policy) {
  let index = 0;
  let cwd = baseCwd;
  while (index < tokens.length) {
    const token = tokens[index];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(token)) {
      index += 1;
      continue;
    }
    const command = basename(token.replace(/\\/g, "/")).toLowerCase();
    if (command === "env") {
      index += 1;
      // GNU env applies only the last -C/--chdir, resolved against the cwd this
      // invocation started in: values must not chain across options.
      const entryCwd = cwd;
      while (index < tokens.length) {
        const arg = tokens[index];
        if (arg === "--") {
          index += 1;
          break;
        }
        if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(arg)) {
          index += 1;
          continue;
        }
        if (["-i", "--ignore-environment", "-0", "--null", "-v", "--debug", "-"].includes(arg)) {
          index += 1;
          continue;
        }
        if (arg === "-u" || arg === "--unset") {
          if (index + 1 < tokens.length) index += 2;
          else index += 1;
          continue;
        }
        if (arg.startsWith("--unset=")) {
          index += 1;
          continue;
        }
        if (arg === "-C" || arg === "--chdir") {
          if (index + 1 >= tokens.length) {
            index += 1;
            break;
          }
          const dir = tokens[index + 1];
          if (policy) {
            cwd = assertSafePath(dir, entryCwd, 0, policy) ?? resolve(entryCwd, dir.replace(/\\/g, "/"));
          }
          index += 2;
          continue;
        }
        if (arg.startsWith("--chdir=")) {
          const dir = arg.slice("--chdir=".length);
          if (policy) {
            cwd = assertSafePath(dir, entryCwd, 0, policy) ?? resolve(entryCwd, dir.replace(/\\/g, "/"));
          }
          index += 1;
          continue;
        }
        if (arg.startsWith("-C") && arg.length > 2) {
          const dir = arg.slice(2);
          if (policy) {
            cwd = assertSafePath(dir, entryCwd, 0, policy) ?? resolve(entryCwd, dir.replace(/\\/g, "/"));
          }
          index += 1;
          continue;
        }
        if (arg === "-S" || arg === "--split-string" || arg.startsWith("--split-string=")) {
          index += 1;
          continue;
        }
        if (arg.startsWith("-")) {
          index += 1;
          continue;
        }
        break;
      }
      continue;
    }
    if (["sudo", "command", "nohup", "time", "setsid"].includes(command)) {
      index += 1;
      while (index < tokens.length && tokens[index].startsWith("-")) index += 1;
      while (index < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[index])) index += 1;
      continue;
    }
    if (command === "timeout") {
      index += 1;
      while (index < tokens.length && tokens[index].startsWith("-")) index += 1;
      if (index < tokens.length) index += 1;
      continue;
    }
    if (command === "nice") {
      index += 1;
      if (tokens[index] === "-n" && index + 1 < tokens.length) index += 2;
      continue;
    }
    if (command === "xargs") {
      index += 1;
      while (index < tokens.length && tokens[index].startsWith("-")) index += 1;
      continue;
    }
    break;
  }
  return { tokens: tokens.slice(index), cwd };
}

function commandName(token) {
  return basename(token.replace(/\\/g, "/")).toLowerCase().replace(/\.exe$/, "");
}

function checkShellGlob(value, policy, shellExpanded) {
  if (typeof value !== "string" || !hasMeta(value)) return;
  const normalized = decodePathText(value).replace(/\\/g, "/");
  const base = normalized.split("/").pop() ?? "";
  if (base.length > 0 && shellGlobMatchesProtected(base, policy.fileMatchers, shellExpanded)) {
    failRule(PRIVACY_RULES.protectedFile, PROTECTED_FILE_GLOB_DETAIL);
  }
}

function shellPathCandidate(token) {
  if (typeof token !== "string" || token.length === 0) return null;
  if (/^(?:https?|ftp):\/\//i.test(token)) return null;
  let candidate = token;
  if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(candidate)) {
    if (/^file:\/\//i.test(candidate)) return candidate;
    return null;
  }
  if (candidate.includes("=")) {
    candidate = candidate.slice(candidate.indexOf("=") + 1);
  }
  if (candidate.length === 0) return null;
  if (candidate.startsWith("-") && !token.includes("=")) return null;
  if (hasMeta(candidate)) {
    const prefix = candidate.replace(/[*?{}\[\]!$].*$/, "").replace(/[\\/]+$/, "");
    if (prefix.length === 0) return null;
    candidate = prefix;
  }
  return candidate;
}

const URL_VALUE_OPTIONS = new Set(["--url", "--proxy", "--referer"]);

// wget options whose operand can trigger network access: -B/--base is always a
// base URI (the origin for resolving relative links from input files), while
// -i/--input-file may be an external URL but defaults to a local file. Both
// operands must be screened with the local HTTP policy even though they are
// consumed as option values.
const WGET_URL_VALUE_OPTIONS = new Set(["-i", "--input-file", "-B", "--base"]);

// The operand of -i/--input-file is a local file unless it carries an explicit
// URL scheme or protocol-relative form; bare words such as "urls.local" are
// filenames, not hosts, and must not be screened by the local HTTP policy.
function isWgetInputFileUrl(value) {
  if (typeof value !== "string") return false;
  const candidate = value.trim();
  if (candidate.startsWith("//")) return true;
  return /^(?:https?|wss?):\/\//i.test(candidate);
}

function screenWgetUrlOperand(option, operand, policy) {
  if (!WGET_URL_VALUE_OPTIONS.has(option)) return;
  if ((option === "-i" || option === "--input-file") && !isWgetInputFileUrl(operand)) return;
  if (isBlockedLocalHttpTarget(operand, policy)) fail(PRIVACY_RULES.localHttp);
}

const CURL_VALUE_OPTIONS = new Set([
  "-o",
  "--output",
  "-m",
  "--max-time",
  "--connect-timeout",
  "-H",
  "--header",
  "-d",
  "--data",
  "--data-raw",
  "--data-binary",
  "--data-urlencode",
  "-X",
  "--request",
  "-u",
  "--user",
  "-A",
  "--user-agent",
  "-e",
  "--referer",
  "-b",
  "--cookie",
  "-c",
  "--cookie-jar",
  "-F",
  "--form",
  "-T",
  "--upload-file",
  "-x",
  "--proxy",
  "--proxy-user",
  "-w",
  "--write-out",
  "-K",
  "--config",
  "--cacert",
  "--capath",
  "--cert",
  "--key",
  "--resolve",
  "--retry",
  "--retry-delay",
  "--retry-max-time",
  "--max-redirs",
  "--limit-rate",
  "-r",
  "--range",
  "--interface",
  "--dns-servers",
]);

// wget options that consume an operand, complete per LC_ALL=C wget --help
// (GNU Wget 1.21.4). Pure flags such as -H (--span-hosts) and -x
// (--force-directories) must not be listed here or they would swallow the
// following input.
const WGET_VALUE_OPTIONS = new Set([
  "-e",
  "--execute",
  "-o",
  "--output-file",
  "-a",
  "--append-output",
  "-i",
  "--input-file",
  "-B",
  "--base",
  "-t",
  "--tries",
  "-O",
  "--output-document",
  "-T",
  "--timeout",
  "--header",
  "-w",
  "--wait",
  "-Q",
  "--quota",
  "-P",
  "--directory-prefix",
  "-U",
  "--user-agent",
  "--referer",
  "--post-data",
  "--post-file",
  "--password",
  "--load-cookies",
  "--save-cookies",
  "--ca-certificate",
  "--certificate",
  "--private-key",
  "--proxy",
  "-A",
  "--accept",
  "-R",
  "--reject",
  "-D",
  "--domains",
  "-l",
  "--level",
  "-I",
  "--include-directories",
  "-X",
  "--exclude-directories",
]);

// Wget short option groups such as "-qihttp://host/x": flags may precede a
// value-taking option inside one token, and the group ends at that option —
// any remainder of the token is its attached operand, not further options.
function checkWgetShortGroup(argument, args, index, policy) {
  for (let offset = 1; offset < argument.length; offset += 1) {
    const shortName = "-" + argument[offset];
    if (!WGET_VALUE_OPTIONS.has(shortName)) continue;
    const attached = argument.slice(offset + 1);
    if (attached.length > 0) {
      screenWgetUrlOperand(shortName, attached, policy);
      return index;
    }
    if (index + 1 < args.length) {
      index += 1;
      screenWgetUrlOperand(shortName, args[index], policy);
    }
    return index;
  }
  return index;
}

function checkHttpCommand(command, args, policy) {
  const valueOptions = command === "wget" ? WGET_VALUE_OPTIONS : CURL_VALUE_OPTIONS;
  let optionsEnded = false;
  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index];
    if (optionsEnded) {
      if (isBlockedLocalHttpTarget(argument, policy)) fail(PRIVACY_RULES.localHttp);
      continue;
    }
    if (argument === "--") {
      optionsEnded = true;
      continue;
    }
    if (argument === "-" || !argument.startsWith("-")) {
      if (isBlockedLocalHttpTarget(argument, policy)) fail(PRIVACY_RULES.localHttp);
      continue;
    }
    if (!argument.startsWith("--")) {
      if (command === "wget") {
        index = checkWgetShortGroup(argument, args, index, policy);
        continue;
      }
      const shortName = argument.slice(0, 2);
      if (valueOptions.has(shortName) && argument.length > 2) {
        // Attached value form such as -oVALUE: the operand is part of this token.
        // Screen it here because an equals split would misread query values inside it.
        const attached = argument.slice(2);
        if (command === "wget" && WGET_URL_VALUE_OPTIONS.has(shortName) && isBlockedLocalHttpTarget(attached, policy)) {
          fail(PRIVACY_RULES.localHttp);
        }
        continue;
      }
    }
    const equals = argument.indexOf("=");
    if (equals !== -1) {
      const name = argument.slice(0, equals);
      if (URL_VALUE_OPTIONS.has(name)) {
        if (isBlockedLocalHttpTarget(argument.slice(equals + 1), policy)) fail(PRIVACY_RULES.localHttp);
      } else if (command === "wget") {
        screenWgetUrlOperand(name, argument.slice(equals + 1), policy);
      }
      continue;
    }
    if (argument.startsWith("--")) {
      if (URL_VALUE_OPTIONS.has(argument)) {
        if (index + 1 < args.length) {
          index += 1;
          if (isBlockedLocalHttpTarget(args[index], policy)) fail(PRIVACY_RULES.localHttp);
        }
        continue;
      }
      if (valueOptions.has(argument)) {
        if (index + 1 < args.length) {
          index += 1;
          if (command === "wget") screenWgetUrlOperand(argument, args[index], policy);
        }
        continue;
      }
      continue;
    }
    const shortName = argument.slice(0, 2);
    if (valueOptions.has(shortName)) {
      if (argument.length <= 2 && index + 1 < args.length) {
        index += 1;
        if (command === "wget" && WGET_URL_VALUE_OPTIONS.has(shortName) && isBlockedLocalHttpTarget(args[index], policy)) {
          fail(PRIVACY_RULES.localHttp);
        }
      }
      continue;
    }
  }
}

function checkShellSegmentHttp(tokens, policy) {
  if (!policy.localHttp.enabled) return;
  for (let index = 0; index < tokens.length; index += 1) {
    const command = commandName(tokens[index]);
    if (command !== "curl" && command !== "wget") continue;
    checkHttpCommand(command, tokens.slice(index + 1), policy);
  }
}

function checkSearchTarget(raw, cwd, root, policy) {
  const target = typeof raw === "string" && raw.length > 0 ? raw : ".";
  if (/^(?:https?|ftp):\/\//i.test(target)) return;
  if (hasMeta(target)) {
    const prefix = target.replace(/[*?{}\[\]!$].*$/, "").replace(/[\\/]+$/, "");
    if (prefix.length === 0) {
      if (policy.broadSearchFromRoot && isPathRootOrAncestor(cwd, root)) {
        fail(PRIVACY_RULES.broadSearch);
      }
      return;
    }
    const resolvedPrefix = isAbsolute(prefix) ? resolve(prefix) : resolve(cwd, prefix.replace(/\\/g, "/"));
    const canonicalPrefix = assertSafePath(prefix, cwd, 0, policy) ?? resolvedPrefix;
    if (policy.broadSearchFromRoot && isPathRootOrAncestor(canonicalPrefix, root)) {
      fail(PRIVACY_RULES.broadSearch);
    }
    return;
  }
  if (isWindowsAbsolute(target)) {
    const rule = ruleForPathText(target, policy);
    if (rule) fail(rule);
    return;
  }
  const canonical = assertSafePath(target, cwd, 0, policy);
  if (policy.broadSearchFromRoot && isPathRootOrAncestor(canonical, root)) {
    fail(PRIVACY_RULES.broadSearch);
  }
}

function optionTakesValue(option, valueOptions) {
  if (!option.startsWith("-")) return false;
  if (option.includes("=")) return false;
  if (valueOptions.has(option)) return true;
  for (const valueOption of valueOptions) {
    if (valueOption.length === 2 && option.startsWith(valueOption) && option.length > 2) return false;
  }
  return false;
}

function parseGrepLike(args, options = {}) {
  const recursiveDefault = Boolean(options.recursiveDefault);
  const filesMode = Boolean(options.filesMode);
  let recursive = recursiveDefault;
  let patternProvided = filesMode;
  let seenDoubleDash = false;
  const positional = [];
  const patternIndices = new Set();
  const valueOptions = new Set([
    "-e",
    "-f",
    "-m",
    "-A",
    "-B",
    "-C",
    "-D",
    "-d",
    "--regexp",
    "--file",
    "--max-count",
    "--after-context",
    "--before-context",
    "--context",
    "--include",
    "--exclude",
    "--exclude-dir",
    "--color",
    "--colour",
    "--label",
    "--device",
    "--directories",
    "--binary-files",
    "--glob",
    "--type",
    "-t",
    "-g",
  ]);

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (!seenDoubleDash && arg === "--") {
      seenDoubleDash = true;
      continue;
    }
    if (!seenDoubleDash && arg.startsWith("--")) {
      if (arg === "--recursive") recursive = true;
      if (arg === "--files") patternProvided = true;
      if (arg === "--regexp") {
        patternProvided = true;
        if (index + 1 < args.length) {
          patternIndices.add(index + 1);
          index += 1;
        }
      } else if (arg === "--file") {
        patternProvided = true;
        index += 1;
      } else if (arg.startsWith("--regexp=")) {
        patternProvided = true;
        patternIndices.add(index);
      } else if (arg.startsWith("--file=")) {
        patternProvided = true;
      } else if (optionTakesValue(arg, valueOptions)) {
        index += 1;
      }
      continue;
    }
    if (!seenDoubleDash && arg.startsWith("-") && arg.length > 1) {
      const flags = arg.slice(1);
      for (let flagIndex = 0; flagIndex < flags.length; flagIndex += 1) {
        const flag = flags[flagIndex];
        if (flag === "r" || flag === "R") recursive = true;
        if (flag === "e" || flag === "f") {
          patternProvided = true;
          if (flag === "e") {
            if (flagIndex === flags.length - 1) {
              if (index + 1 < args.length) patternIndices.add(index + 1);
              index += 1;
            } else {
              patternIndices.add(index);
            }
          } else if (flagIndex === flags.length - 1) {
            index += 1;
          }
          break;
        }
        if (options.valueFlags && options.valueFlags.has(flag)) {
          if (flagIndex === flags.length - 1) index += 1;
          break;
        }
      }
      continue;
    }
    positional.push({ value: arg, index });
  }

  if (!patternProvided) {
    const pattern = positional.shift();
    if (pattern) patternIndices.add(pattern.index);
  }
  const searchPaths = positional.map((item) => item.value);
  if (searchPaths.length === 0 && recursive) searchPaths.push(".");
  return { recursive, searchPaths, patternIndices };
}

function checkShellSegmentSearch(tokens, cwd, root, depth, policy) {
  const { tokens: stripped } = stripWrappers(tokens);
  if (stripped.length === 0) return;
  const rawCommand = stripped[0];
  const command = commandName(rawCommand);
  const args = stripped.slice(1);

  if (["sh", "bash", "zsh", "dash", "ksh"].includes(command)) {
    const dashC = args.findIndex((arg) => arg === "-c" || arg === "-lc" || arg === "-cl");
    if (dashC >= 0 && args[dashC + 1]) {
      checkShellCommandText(args[dashC + 1], cwd, root, depth + 1, policy);
    }
    return;
  }

  if (command === "cd") {
    return;
  }

  if (command === "grep" || command === "egrep" || command === "fgrep") {
    const parsed = parseGrepLike(args, {
      recursiveDefault: false,
      valueFlags: new Set(["m", "A", "B", "C", "D", "d"]),
    });
    for (const path of parsed.searchPaths) checkSearchTarget(path, cwd, root, policy);
    return;
  }

  if (command === "rg" || command === "ag" || command === "ack") {
    const parsed = parseGrepLike(args, {
      recursiveDefault: true,
      filesMode: args.includes("--files"),
      valueFlags: new Set(["g", "t", "m", "A", "B", "C", "T", "j"]),
    });
    for (const path of parsed.searchPaths) checkSearchTarget(path, cwd, root, policy);
    return;
  }

  if (command === "find") {
    let index = 0;
    while (index < args.length && /^-[LHP]$/.test(args[index])) index += 1;
    const paths = [];
    while (index < args.length && !args[index].startsWith("-") && args[index] !== "!" && args[index] !== "(") {
      paths.push(args[index]);
      index += 1;
    }
    if (paths.length === 0) paths.push(".");
    for (const path of paths) checkSearchTarget(path, cwd, root, policy);
    return;
  }

  if (command === "fd") {
    const parsed = parseGrepLike(args, {
      recursiveDefault: true,
      valueFlags: new Set(["t", "e", "E", "d", "x", "X", "c", "j", "S", "o"]),
    });
    for (const path of parsed.searchPaths) checkSearchTarget(path, cwd, root, policy);
    return;
  }

  if (command === "tree") {
    const paths = [];
    const valueOptions = new Set(["-L", "-I", "-P", "-o"]);
    for (let index = 0; index < args.length; index += 1) {
      const arg = args[index];
      if (arg.startsWith("-")) {
        if (!arg.includes("=") && valueOptions.has(arg)) index += 1;
        continue;
      }
      paths.push(arg);
    }
    if (paths.length === 0) paths.push(".");
    for (const path of paths) checkSearchTarget(path, cwd, root, policy);
    return;
  }

  if (command === "ls") {
    const recursive = args.some((arg) => arg === "-R" || arg === "--recursive" || (/^-[A-Za-z]+$/.test(arg) && arg.includes("R")));
    const positional = args.filter((arg) => !arg.startsWith("-"));
    if (recursive) {
      const paths = positional.length > 0 ? positional : ["."];
      for (const path of paths) checkSearchTarget(path, cwd, root, policy);
    } else {
      for (const path of positional) {
        if (hasMeta(path)) checkSearchTarget(path, cwd, root, policy);
      }
    }
    return;
  }

  if (command === "du") {
    const positional = args.filter((arg) => !arg.startsWith("-"));
    const paths = positional.length > 0 ? positional : ["."];
    for (const path of paths) checkSearchTarget(path, cwd, root, policy);
    return;
  }

  if (command === "git") {
    let index = 0;
    let gitCwd = cwd;
    while (index < args.length && args[index].startsWith("-")) {
      if (args[index] === "-C" && index + 1 < args.length) {
        const nextCwd = assertSafePath(args[index + 1], gitCwd, 0, policy) ?? resolve(gitCwd, args[index + 1]);
        gitCwd = nextCwd;
        index += 2;
        continue;
      }
      if (args[index] === "-c" && index + 1 < args.length) {
        index += 2;
        continue;
      }
      index += 1;
    }
    const subcommand = args[index];
    if (subcommand === "grep") {
      const parsed = parseGrepLike(args.slice(index + 1), { recursiveDefault: true, valueFlags: new Set(["e", "f", "m", "A", "B", "C"]) });
      for (const path of parsed.searchPaths) checkSearchTarget(path, gitCwd, root, policy);
    }
  }
}

// Options whose value the receiving program interprets as a glob pattern
// instead of a pathname. Their matchers match file names with a leading "."
// (verified against GNU findutils, GNU grep, GNU tar, and Git), and the shell
// passes unmatched patterns through unchanged, so values in these positions
// keep the conservative overlap check regardless of quoting.
const GENERIC_PATTERN_OPTIONS = new Set(["include", "exclude", "exclude-dir", "glob", "filter"]);
const FIND_PATTERN_OPTIONS = new Set(["name", "iname", "path", "ipath", "regex", "iregex"]);
const SHORT_PATTERN_OPTIONS = new Set(["g"]);

function markPatternOptionTokens(segment, offset, args, command, patternTokens, patternValues) {
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg.startsWith("--")) {
      const equals = arg.indexOf("=");
      const name = equals === -1 ? arg.slice(2) : arg.slice(2, equals);
      if (!GENERIC_PATTERN_OPTIONS.has(name)) continue;
      if (equals !== -1) {
        const token = segment[offset + index];
        if (token) patternTokens.add(token);
      } else if (index + 1 < args.length) {
        const valueToken = segment[offset + index + 1];
        if (valueToken) patternTokens.add(valueToken);
      }
      continue;
    }
    if (!arg.startsWith("-") || arg.length < 2) continue;
    const body = arg.slice(1);
    const options =
      command === "find"
        ? [...FIND_PATTERN_OPTIONS, ...SHORT_PATTERN_OPTIONS]
        : [...SHORT_PATTERN_OPTIONS];
    for (const option of options) {
      if (body === option) {
        if (index + 1 < args.length) {
          const valueToken = segment[offset + index + 1];
          if (valueToken) patternTokens.add(valueToken);
        }
      } else if (body.startsWith(option) && body.length > option.length) {
        // Attached short form like -namePATTERN or -gPATTERN: the glob is
        // embedded after the option name, so the checked value is the rest.
        const token = segment[offset + index];
        if (token) {
          patternTokens.add(token);
          patternValues.set(token, body.slice(option.length));
        }
      }
    }
  }
}

function shellPatternTokens(segments) {
  const skipped = new Set();
  const gitPathspecs = new Map();
  const patternTokens = new Set();
  const patternValues = new Map();
  for (const segment of segments) {
    const words = segment.map((token) => token.value);
    const { tokens: stripped } = stripWrappers(words);
    if (stripped.length === 0) continue;
    const command = commandName(stripped[0]);
    const args = stripped.slice(1);
    const offset = segment.length - args.length;
    if (command === "git") {
      let index = 0;
      while (args[index]?.startsWith("-")) {
        index += ["-C", "-c"].includes(args[index]) ? 2 : 1;
      }
      // Every Git subcommand accepts pathspecs after "--", and Git pathspec
      // matching matches leading dots, so all of them are program-pattern
      // positions. "--no-index" compares local file paths instead, which are
      // ordinary pathname arguments.
      const separator = args.indexOf("--", index + 1);
      if (separator < 0 || args.slice(index + 1, separator).includes("--no-index")) continue;
      /* Strip long magic or short signatures with an optional terminating colon. */
      for (const token of segment.slice(offset + separator + 1)) {
        gitPathspecs.set(token, token.value.replace(/^:(?:\([^)]*\)|[/!^]*:?)/, ""));
        patternTokens.add(token);
      }
      continue;
    }
    markPatternOptionTokens(segment, offset, args, command, patternTokens, patternValues);
    let parsed = null;
    if (command === "grep" || command === "egrep" || command === "fgrep") {
      parsed = parseGrepLike(args, { recursiveDefault: false, valueFlags: new Set(["m", "A", "B", "C", "D", "d"]) });
    } else if (command === "rg" || command === "ag" || command === "ack") {
      parsed = parseGrepLike(args, {
        recursiveDefault: true,
        filesMode: args.includes("--files"),
        valueFlags: new Set(["g", "t", "m", "A", "B", "C", "T", "j"]),
      });
    } else if (command === "fd") {
      parsed = parseGrepLike(args, {
        recursiveDefault: true,
        valueFlags: new Set(["g", "t", "e", "E", "d", "x", "X", "c", "j", "S", "o"]),
      });
    } else {
      continue;
    }
    for (const patternIndex of parsed.patternIndices) {
      const token = segment[offset + patternIndex];
      if (token) skipped.add(token);
    }
  }
  return { skipped, gitPathspecs, patternTokens, patternValues };
}

function checkShellCommandText(command, cwd, root, depth = 0, policy) {
  if (depth > 8) return;
  const tokens = tokenizeShell(command);
  const segments = splitSegments(tokens);
  const { skipped, gitPathspecs, patternTokens, patternValues } = shellPatternTokens(segments);

  const tokenChunks = new Map();
  let chunk = 0;
  let chunkCount = 0;
  for (const token of tokens) {
    if (token.type === "sep") {
      if (!/^(?:>>?|<<?|<<<)$/.test(token.value)) chunk += 1;
      continue;
    }
    tokenChunks.set(token, chunk);
    chunkCount = Math.max(chunkCount, chunk + 1);
  }

  const segmentsByChunk = new Map();
  for (const segment of segments) {
    const segmentChunk = tokenChunks.get(segment[0]);
    if (segmentChunk !== undefined) segmentsByChunk.set(segmentChunk, segment);
  }

  const chunkCwds = new Map();
  const segmentEntries = [];
  let segmentCwd = cwd;
  for (let chunkIndex = 0; chunkIndex < chunkCount; chunkIndex += 1) {
    chunkCwds.set(chunkIndex, segmentCwd);
    const segment = segmentsByChunk.get(chunkIndex);
    if (!segment) continue;

    const words = segment.map((token) => token.value);
    const { tokens: stripped, cwd: commandCwd } = stripWrappers(words, segmentCwd, policy);
    segmentEntries.push({
      words,
      cwd: commandCwd,
      tokens: segment,
      wrapperCount: words.length - stripped.length,
    });
    if (stripped.length > 0 && commandName(stripped[0]) === "cd") {
      const target = cdTarget(stripped.slice(1));
      if (target) {
        segmentCwd = assertSafePath(target, segmentCwd, 0, policy) ?? resolve(segmentCwd, target.replace(/\\/g, "/"));
      }
    }
  }

  const tokenCwds = new Map();
  for (const token of tokens) {
    if (token.type === "word") tokenCwds.set(token, chunkCwds.get(tokenChunks.get(token)) ?? cwd);
  }
  for (const entry of segmentEntries) {
    for (let index = entry.wrapperCount; index < entry.tokens.length; index += 1) {
      tokenCwds.set(entry.tokens[index], entry.cwd);
    }
  }

  for (const token of tokens) {
    // A token marked as a program-pattern position is checked even when a
    // grep-like parser classified it as a search pattern (for example fd -g,
    // whose glob value must not be treated as a positional expression).
    if (token.type !== "word" || (skipped.has(token) && !patternTokens.has(token))) continue;
    const value = gitPathspecs.get(token) ?? patternValues.get(token) ?? token.value;
    // The dotfile exemption applies only to wildcards an ordinary shell
    // expands as pathname arguments: unquoted and not in a program-pattern
    // position (find -name, grep --include, Git pathspecs, ...). Unmatched
    // patterns are passed through by the shell unchanged and those program
    // matchers do match leading dots, so every other position, quoted values
    // included, keeps the conservative overlap check.
    const shellExpanded = token.shellGlob && !patternTokens.has(token);
    const rule = ruleForTokenText(value, policy, shellExpanded);
    if (rule) fail(rule);
    if (!(gitPathspecs.has(token) && !token.shellGlob)) checkShellGlob(value, policy, shellExpanded);
    const candidate = shellPathCandidate(value);
    const tokenCwd = tokenCwds.get(token) ?? cwd;
    if (candidate) assertSafePath(candidate, tokenCwd, 0, policy);
  }

  for (const entry of segmentEntries) {
    checkShellSegmentHttp(entry.words, policy);
    checkShellSegmentSearch(entry.words, entry.cwd, root, depth, policy);
  }
}

function checkShell(input, root, policy) {
  const command = firstString(input, ["command", "cmd", "script", "commandLine", "command_line"]);
  const workdir = typeof input === "string" ? null : firstString(input, ["workdir", "cwd", "directory", "dir"]);
  let base = root;
  if (workdir) {
    const canonical = assertSafePath(workdir, root, 0, policy);
    base = canonical ?? resolve(root, workdir.replace(/\\/g, "/"));
  }
  if (!command) return;
  checkShellCommandText(command, base, root, 0, policy);
}

function extractHostFromUrl(value) {
  let candidate = String(value).trim().replace(/^["']|["']$/g, "");
  if (candidate.length === 0) return null;
  if (/^file:/i.test(candidate)) return null;
  if (candidate.startsWith("//")) candidate = `http:${candidate}`;
  const hasScheme = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(candidate) || /^(?:https?|wss?|file|data):/i.test(candidate);
  if (!hasScheme) candidate = `http://${candidate}`;
  try {
    const parsed = new URL(candidate);
    if (!parsed.hostname) return null;
    return normalizeHost(parsed.hostname);
  } catch {
    return null;
  }
}

function isLocalHttpTarget(value) {
  if (typeof value !== "string") return false;
  const candidate = value.trim();
  if (candidate.length === 0) return false;
  if (/^(?:file|data|mailto):/i.test(candidate)) return false;
  if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(candidate) && !/^(?:https?|wss?):\/\//i.test(candidate)) return false;
  if (candidate.startsWith("[") || /^[0-9a-f:]+$/i.test(candidate)) {
    const host = extractHostFromUrl(`http://${candidate}`);
    if (host && (host.includes(":") || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host))) return isLocalHostname(host);
  }
  const host = extractHostFromUrl(candidate);
  if (!host) return false;
  return isLocalHostname(host);
}

function extractOriginFromUrl(value) {
  let candidate = String(value).trim().replace(/^["']|["']$/g, "");
  if (candidate.length === 0) return null;
  if (/^file:/i.test(candidate)) return null;
  if (candidate.startsWith("//")) candidate = `http:${candidate}`;
  const hasScheme = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(candidate) || /^(?:https?|wss?|file|data):/i.test(candidate);
  if (!hasScheme) candidate = `http://${candidate}`;
  try {
    const parsed = new URL(candidate);
    if (!parsed.hostname) return null;
    if (parsed.origin === "null") return null;
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

function isBlockedLocalHttpTarget(value, policy) {
  if (!policy.localHttp.enabled) return false;
  if (!isLocalHttpTarget(value)) return false;
  const origin = extractOriginFromUrl(value);
  if (origin !== null && policy.localHttp.allowedOrigins.has(origin)) return false;
  return true;
}

function checkWebfetch(input, root, policy) {
  const values = [];
  if (typeof input === "string") values.push(input);
  else collectStrings(input, new Set(["url", "urls", "uri", "href", "target", "urlstring", "endpoint"]), values);
  for (const value of values) {
    if (/^file:/i.test(value.trim())) {
      assertSafePath(value.trim(), root, 0, policy);
      continue;
    }
    if (isBlockedLocalHttpTarget(value, policy)) fail(PRIVACY_RULES.localHttp);
  }
}

function checkSubagentPrompt(input, policy) {
  if (!policy.promptLeakEnabled) return;
  if (typeof input === "string") {
    checkPromptText(input, policy);
    return;
  }
  if (!input || typeof input !== "object") return;
  const promptValues = [];
  collectStrings(input, new Set(["prompt", "instructions", "instruction", "message", "messages", "task", "description", "text", "content"]), promptValues);
  for (const value of promptValues) checkPromptText(value, policy);
}

function isPlaceholderSegment(segment) {
  return /^(?:<[^>]*>|\{[^}]*\}|\$[A-Za-z_{][A-Za-z0-9_{}]*|\.{2,}|\*+|:?[A-Za-z_][A-Za-z0-9_]*\.\.\.)$/.test(segment) || /^[*<$:{]/.test(segment);
}

function isRuleContext(text, index) {
  const before = text.slice(Math.max(0, index - 48), index);
  return /\b(?:keine?|kein|nicht|never|not|do\s+not|don't)\b(?:\s+\S+){0,3}\s*$/i.test(before);
}

function checkPromptText(value, policy) {
  if (typeof value !== "string" || value.length === 0) return;

  const normalized = value.replace(/\\/g, "/");
  const pathPattern = /[A-Za-z]:\/[^\s"'`<>|,;]+|[^\s"'`<>|,;]*\/[^\s"'`<>|,;]*/g;
  let match;
  while ((match = pathPattern.exec(normalized)) !== null) {
    let candidate = match[0].replace(/^[("'`\[]+|[)\]"'`,;:!?]+$/g, "");
    candidate = candidate.replace(/\.+$/, (dots) => (candidate.endsWith(".mp4") || candidate.endsWith(".log") ? dots : ""));
    const equalsIndex = candidate.indexOf("=");
    const slashIndex = candidate.indexOf("/");
    if (equalsIndex !== -1 && (slashIndex === -1 || equalsIndex < slashIndex)) {
      candidate = candidate.slice(equalsIndex + 1);
    }
    const components = candidate.split("/").filter((part) => part && part !== "." && part !== "..");
    for (let index = 0; index < components.length; index += 1) {
      const lower = components[index].toLowerCase();
      if (policy.pathComponents.has(lower)) {
        const next = components[index + 1];
        if (next && !isPlaceholderSegment(next)) {
          const remaining = components.slice(index + 1);
          const onlyProtectedDirs = remaining.every((part) => policy.pathComponents.has(part.toLowerCase()));
          if (!onlyProtectedDirs) fail(PRIVACY_RULES.promptLeak);
        }
      }
      if (matchesBlockedFile(components[index], policy.promptFileMatchers) && components.length > 1) {
        if (!isRuleContext(normalized, match.index)) fail(PRIVACY_RULES.promptLeak);
      }
    }
  }

  if (/(?<!\d)\d{16,22}(?!\d)/.test(normalized)) fail(PRIVACY_RULES.promptLeak);

  if (policy.tokenPatterns) {
    const credentialKey = /\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|session[_-]?id|cookie|authorization|auth[_-]?token|set-cookie)\b["']?\s*[:=]\s*["']?([^\s"',;}]+)/gi;
    while ((match = credentialKey.exec(normalized)) !== null) {
      const credentialValue = match[1];
      if (!/^(?:<[^>]+>|\{[^}]+\}|\$[A-Za-z_{].*|\.{3,}|x{3,}|redacted|ses_synthetic[A-Za-z0-9_-]*)$/i.test(credentialValue)) {
        fail(PRIVACY_RULES.promptLeak);
      }
    }
    if (/\bBearer\s+[A-Za-z0-9._~+/-]{8,}/i.test(normalized)) fail(PRIVACY_RULES.promptLeak);
    if (/\b(?:sk|pk)-[A-Za-z0-9_-]{12,}/.test(normalized)) fail(PRIVACY_RULES.promptLeak);
    if (/\bgh[pousr]_[A-Za-z0-9]{12,}/.test(normalized)) fail(PRIVACY_RULES.promptLeak);
    if (/\bAKIA[0-9A-Z]{16}\b/.test(normalized)) fail(PRIVACY_RULES.promptLeak);
    if (/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/.test(normalized)) fail(PRIVACY_RULES.promptLeak);
    if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(normalized)) fail(PRIVACY_RULES.promptLeak);
    if (/https?:\/\/[^/\s:@]+:[^/\s@]+@/i.test(normalized)) fail(PRIVACY_RULES.promptLeak);
  }

  if (/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b[^\n]*\b(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL)\b/i.test(normalized)) {
    fail(PRIVACY_RULES.promptLeak);
  }
  if (/^\s*(?:\[)?(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL)(?:\])?\b[^\n]*\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}/im.test(normalized)) {
    fail(PRIVACY_RULES.promptLeak);
  }
  if (/^\s*\[(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL)\]/m.test(normalized)) {
    fail(PRIVACY_RULES.promptLeak);
  }
  if (/"[A-Z]+ [^"\n]+ HTTP\/\d(?:\.\d)?"/.test(normalized)) fail(PRIVACY_RULES.promptLeak);
}

function normalizeTool(tool) {
  const name = String(tool ?? "").trim().toLowerCase().replace(/[\s-]+/g, "_");
  if (["read", "read_file", "readfile", "view", "view_file", "open_file"].includes(name)) return "read";
  if (["grep", "rg", "ripgrep", "search", "search_files"].includes(name)) return "grep";
  if (["glob", "find", "find_files", "file_glob"].includes(name)) return "glob";
  if (["patch", "apply_patch", "edit", "write", "multiedit", "create_file", "replace"].includes(name)) return "patch";
  if (["shell", "bash", "sh", "zsh", "terminal", "exec", "execute", "run", "run_command", "command", "cmd"].includes(name)) return "shell";
  if (["webfetch", "web_fetch", "fetch", "fetch_url", "http_get"].includes(name)) return "webfetch";
  if (["subagent", "sub_agent", "task", "agent", "dispatch"].includes(name)) return "subagent";
  return null;
}

/**
 * Check recognized tool names and input shapes without executing them. Unknown
 * tools pass through; local-host classification is syntactic, not DNS lookup.
 * These heuristics complement, rather than replace, OS access controls.
 */
export function checkPrivacy(tool, input, root, config) {
  if (config && typeof config === "object" && config.privacy && config.privacy.enabled === false) {
    return undefined;
  }
  const normalizedRoot = resolve(typeof root === "string" && root.length > 0 ? root : ".");
  const normalizedTool = normalizeTool(tool);
  if (!normalizedTool) return undefined;
  const policy = createPolicy(config);

  if (normalizedTool === "read") {
    checkRead(input, normalizedRoot, policy);
  } else if (normalizedTool === "grep") {
    checkGrep(input, normalizedRoot, policy);
  } else if (normalizedTool === "glob") {
    checkGlob(input, normalizedRoot, policy);
  } else if (normalizedTool === "patch") {
    checkPatch(input, normalizedRoot, policy);
  } else if (normalizedTool === "shell") {
    checkShell(input, normalizedRoot, policy);
  } else if (normalizedTool === "webfetch") {
    checkWebfetch(input, normalizedRoot, policy);
  } else if (normalizedTool === "subagent") {
    checkSubagentPrompt(input, policy);
  }
  return undefined;
}
