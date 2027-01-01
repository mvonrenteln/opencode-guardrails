import { ruleError } from "./errors.mjs";

function escapeRegexCharacter(character) {
  return character.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function escapeCharacterClassCharacter(character) {
  return character.replace(/[\\\]^[]/g, "\\$&");
}

/**
 * Compiles a simple glob pattern into a case-insensitive regular expression.
 * Anchors the entire input; "*" and "?" do not cross "/", while "**" does.
 * Supports character classes and backslash escapes.
 * Throws on malformed patterns or unescaped trailing backslashes.
 */
export function globToRegExp(pattern) {
  if (typeof pattern !== "string" || pattern.length === 0) {
    throw ruleError("INVALID_GLOB");
  }

  let source = "^";
  for (let index = 0; index < pattern.length; index += 1) {
    const character = pattern[index];

    if (character === "\\") {
      index += 1;
      if (index >= pattern.length) throw ruleError("INVALID_GLOB");
      source += escapeRegexCharacter(pattern[index]);
      continue;
    }

    if (character === "*") {
      if (pattern[index + 1] === "*") {
        index += 1;
        if (pattern[index + 1] === "/") {
          index += 1;
          source += "(?:.*/)?";
        } else {
          source += ".*";
        }
      } else {
        source += "[^/]*";
      }
      continue;
    }

    if (character === "?") {
      source += "[^/]";
      continue;
    }

    if (character === "[") {
      let cursor = index + 1;
      let negation = "";
      if (pattern[cursor] === "!" || pattern[cursor] === "^") {
        negation = "^";
        cursor += 1;
      }
      let content = "";
      let closed = false;
      for (; cursor < pattern.length; cursor += 1) {
        const member = pattern[cursor];
        if (member === "]") {
          closed = true;
          break;
        }
        if (member === "\\") {
          cursor += 1;
          if (cursor >= pattern.length) throw ruleError("INVALID_GLOB");
          content += escapeCharacterClassCharacter(pattern[cursor]);
          continue;
        }
        if (member === "[") {
          content += "\\[";
          continue;
        }
        if (member === "^") {
          content += "\\^";
          continue;
        }
        content += member;
      }
      if (!closed || content.length === 0) throw ruleError("INVALID_GLOB");
      source += `[${negation}${content}]`;
      index = cursor;
      continue;
    }

    source += escapeRegexCharacter(character);
  }
  source += "$";

  try {
    return new RegExp(source, "i");
  } catch {
    throw ruleError("INVALID_GLOB");
  }
}
