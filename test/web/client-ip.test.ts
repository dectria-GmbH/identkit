import { describe, expect, it } from "vitest";
import { clientKeyFromIp } from "../../src/web/index.js";

describe("clientKeyFromIp", () => {
  it.each([
    ["198.51.100.7", "198.51.100.7"],
    ["  198.51.100.7 ", "198.51.100.7"],
    ["::ffff:198.51.100.7", "198.51.100.7"],
    ["::ffff:c633:6407", "198.51.100.7"],
    ["2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"],
    ["2001:DB8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::/64"],
    ["2001:0db8:0001:0002::1", "2001:db8:1:2::/64"],
    ["2001:db8::", "2001:db8:0:0::/64"],
    ["2001:db8:0:0:0:0:0:1", "2001:db8:0:0::/64"],
    ["::1", "0:0:0:0::/64"],
    ["::", "0:0:0:0::/64"],
    ["[2001:db8:1:2::5]", "2001:db8:1:2::/64"],
    ["fe80::1%eth0", "fe80:0:0:0::/64"],
    ["64:ff9b::198.51.100.7", "64:ff9b:0:0::/64"],
  ])("maps %s to %s", (address, key) => {
    expect(clientKeyFromIp(address)).toBe(key);
  });

  it("gives every address of one /64 the same key", () => {
    const keys = new Set(
      ["2001:db8:1:2::1", "2001:db8:1:2:aaaa:bbbb:cccc:dddd", "2001:db8:1:2::"].map(
        clientKeyFromIp,
      ),
    );
    expect(keys.size).toBe(1);
    expect(clientKeyFromIp("2001:db8:1:3::1")).not.toBe(clientKeyFromIp("2001:db8:1:2::1"));
  });

  it.each([
    "",
    "unknown",
    "198.51.100",
    "198.51.100.256",
    "198.51.100.07",
    "198.51.100.7.1",
    "2001:db8::1::2",
    "2001:db8:1:2:3:4:5:6:7",
    "2001:db8:1:2:3:4:5",
    "2001:db8:g::1",
    "12345::1",
    "::ffff:198.51.100.999",
    "1.2.3.4, 5.6.7.8",
    "198.51.100.7%eth0",
    "fe80::1%",
    "198.51.100.7%a:b",
  ])("throws for %j", (address) => {
    expect(() => clientKeyFromIp(address)).toThrow(TypeError);
  });
});
