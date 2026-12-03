/**
 * The `clientKey` for a client address: an IPv4 address as it is, an IPv6 address as its /64
 * prefix. One client often holds a whole /64, so the full address would give it 2^64 keys and
 * no send limit would bind. An IPv4-mapped IPv6 address (`::ffff:192.0.2.1`) counts as IPv4.
 * Throws `TypeError` for text that is not an IP address, so a bad header never becomes a key.
 */
export function clientKeyFromIp(address: string): string {
  const text = address.trim().replace(/^\[(.*)]$/, "$1");
  const zone = text.indexOf("%");
  // A zone id belongs to a link-local IPv6 address, and it is not empty.
  if (zone !== -1 && (!text.includes(":") || zone === text.length - 1)) {
    throw new TypeError("clientKeyFromIp: not an IP address");
  }
  const bare = zone === -1 ? text : text.slice(0, zone);
  if (bare.includes(":")) return keyOfIpv6(bare);
  const octets = parseIpv4(bare);
  if (octets === null) throw new TypeError("clientKeyFromIp: not an IP address");
  return octets.join(".");
}

function parseIpv4(text: string): number[] | null {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null;
    const value = Number(part);
    if (value > 255) return null;
    octets.push(value);
  }
  return octets;
}

function parseGroups(text: string): number[] | null {
  if (text === "") return [];
  const groups: number[] = [];
  for (const group of text.split(":")) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
    groups.push(Number.parseInt(group, 16));
  }
  return groups;
}

/** The eight 16-bit groups of an IPv6 address, or null if the text is not one. */
function parseIpv6(text: string): number[] | null {
  const lastColon = text.lastIndexOf(":");
  let prefix = text.slice(0, lastColon + 1);
  const tail: number[] = [];
  const last = text.slice(lastColon + 1);
  if (last.includes(".")) {
    const octets = parseIpv4(last);
    if (octets === null) return null;
    const [a = 0, b = 0, c = 0, d = 0] = octets;
    tail.push(a * 256 + b, c * 256 + d);
    if (!prefix.endsWith("::")) prefix = prefix.slice(0, -1);
  } else {
    prefix = text;
  }
  const halves = prefix.split("::");
  if (halves.length > 2) return null;
  const head = parseGroups(halves[0] ?? "");
  if (head === null) return null;
  if (halves.length === 1) {
    const all = [...head, ...tail];
    return all.length === 8 ? all : null;
  }
  const after = parseGroups(halves[1] ?? "");
  if (after === null) return null;
  const known = [...after, ...tail];
  const missing = 8 - head.length - known.length;
  return missing >= 1 ? [...head, ...new Array<number>(missing).fill(0), ...known] : null;
}

function keyOfIpv6(text: string): string {
  const groups = parseIpv6(text);
  if (groups === null) throw new TypeError("clientKeyFromIp: not an IP address");
  const [g0 = 0, g1 = 0, g2 = 0, g3 = 0, g4 = 0, g5 = 0, g6 = 0, g7 = 0] = groups;
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
    return [g6 >> 8, g6 & 255, g7 >> 8, g7 & 255].join(".");
  }
  return `${[g0, g1, g2, g3].map((group) => group.toString(16)).join(":")}::/64`;
}
