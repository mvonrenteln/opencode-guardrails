/**
 * Shared syntactic local-host classification for the privacy and browser
 * rules. This is intentionally the union of both former implementations so
 * neither consumer is weakened: loopback and private IPv4 ranges, loopback
 * and unique-local/link-local IPv6, IPv4-mapped IPv6, localhost names and
 * the .local/.internal suffixes. No DNS resolution is performed.
 */

export function normalizeHost(hostname) {
  return hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
}

function isLocalIpv4(hostname) {
  if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname)) return false;
  const octets = hostname.split(".").map(Number);
  if (octets.some((octet) => octet < 0 || octet > 255)) return false;
  if (octets[0] === 127 || octets[0] === 0) return true;
  if (octets[0] === 10) return true;
  if (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) return true;
  if (octets[0] === 192 && octets[1] === 168) return true;
  if (octets[0] === 169 && octets[1] === 254) return true;
  if (octets[0] === 100 && octets[1] >= 64 && octets[1] <= 127) return true;
  return false;
}

function isLocalIpv6(hostname) {
  if (!hostname.includes(":")) return false;
  if (hostname === "::1" || hostname === "::") return true;
  if (
    hostname.startsWith("fe8") ||
    hostname.startsWith("fe9") ||
    hostname.startsWith("fea") ||
    hostname.startsWith("feb")
  ) {
    return true;
  }
  if (/^f[cd][0-9a-f]{0,2}:/.test(hostname)) return true;
  if (/^(?:f[cd][0-9a-f]{0,2}|fe[89ab][0-9a-f]):/.test(hostname)) return true;
  if (hostname.startsWith("::ffff:")) {
    const tail = hostname.slice(7);
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(tail)) return isLocalIpv4(tail);
    const hexParts = tail.split(":");
    if (hexParts.length === 2) {
      const high = Number.parseInt(hexParts[0], 16);
      const low = Number.parseInt(hexParts[1], 16);
      if (Number.isFinite(high) && Number.isFinite(low)) {
        const octets = [(high >> 8) & 255, high & 255, (low >> 8) & 255, low & 255];
        return isLocalIpv4(octets.join("."));
      }
    }
    return true;
  }
  return false;
}

export function isLocalHostname(hostname) {
  const host = normalizeHost(hostname);
  if (!host) return false;
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (host === "host.docker.internal" || host === "host.containers.internal") return true;
  if (host.endsWith(".local") || host.endsWith(".internal")) return true;
  if (isLocalIpv4(host) || isLocalIpv6(host)) return true;
  return false;
}
