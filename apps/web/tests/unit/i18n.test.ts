import { describe, expect, it } from "vitest";
import en from "@/messages/en.json";
import ro from "@/messages/ro.json";

type Tree = { [k: string]: string | Tree };

function flatten(tree: Tree, prefix = ""): Record<string, string> {
  return Object.entries(tree).reduce<Record<string, string>>((acc, [k, v]) => {
    const key = prefix ? `${prefix}.${k}` : k;
    return typeof v === "string" ? { ...acc, [key]: v } : { ...acc, ...flatten(v, key) };
  }, {});
}

const placeholders = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();

describe("translation dictionaries", () => {
  const flatRo = flatten(ro as Tree);
  const flatEn = flatten(en as Tree);

  it("have identical keys", () => {
    expect(Object.keys(flatRo).sort()).toEqual(Object.keys(flatEn).sort());
  });

  it("have no empty values", () => {
    for (const [k, v] of [...Object.entries(flatRo), ...Object.entries(flatEn)]) {
      expect(v.trim(), k).not.toBe("");
    }
  });

  it("use the same interpolation placeholders", () => {
    for (const key of Object.keys(flatRo)) {
      expect(placeholders(flatRo[key]), key).toEqual(placeholders(flatEn[key]));
    }
  });

  it("contain Romanian diacritics in the Romanian dictionary (sanity check)", () => {
    expect(Object.values(flatRo).join(" ")).toMatch(/[ăâîșț]/);
  });
});
