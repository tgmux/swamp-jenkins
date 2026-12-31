import { assertEquals, assertThrows } from "jsr:@std/assert@1.0.19";
import { diffPaths, el, normalize, parseXml, writeXml } from "./xml.ts";

Deno.test("parses declarations, comments, CDATA, entities and attributes", () => {
  const n = parseXml(
    `<?xml version='1.1'?>\n<!-- c --><a x='1' y="&lt;&#65;"><b>q &amp; &#x42;</b><c><![CDATA[<&>]]></c><d/></a>\n`,
  );
  assertEquals(n.attrs, [["x", "1"], ["y", "<A"]]);
  assertEquals(n.children.map((c) => c.text), ["q & B", "<&>", ""]);
});

Deno.test("refuses malformed documents and DTDs", () => {
  for (
    const bad of [
      "",
      "<a>",
      "<a></b>",
      "<a/><b/>",
      "x<a/>",
      "<a x=1/>",
      "<a>&nope;</a>",
      "<a>&constructor;</a>",
      "<a>& b</a>",
      `<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>`,
      "<a",
    ]
  ) {
    assertThrows(() => parseXml(bad), Error, "XML", bad);
  }
});

Deno.test("text survives a round trip", () => {
  const t = `a < b && "c" > 'd'\n\ttab ü 😀 ]]>`;
  assertEquals(parseXml(writeXml(el("a", [el("b", t)]))).children[0].text, t);
  assertEquals(parseXml(writeXml(el("a", "x\r\ny"))).text, "x\r\ny");
  assertThrows(() => writeXml(el("a", "\x01")), Error, "control character");
});

Deno.test("normalize ignores what Jenkins changes by itself", () => {
  const a = parseXml(
    `<j plugin="p@1">\n  <actions/>\n  <b>1</b>\n  <a>2</a>\n</j>`,
  );
  const b = parseXml(`<j><a>2</a><b>1</b></j>`);
  assertEquals(normalize(a), normalize(b));
});

Deno.test("normalize keeps list order and leaf whitespace", () => {
  const n = (s: string) => JSON.stringify(normalize(parseXml(s)));
  assertEquals(
    n("<l><s>1</s><s>2</s></l>") === n("<l><s>2</s><s>1</s></l>"),
    false,
  );
  assertEquals(n("<l><s> 1</s></l>") === n("<l><s>1</s></l>"), false);
});

Deno.test("diffPaths names places, never values", () => {
  const d = diffPaths(
    normalize(parseXml("<j><a>hush</a><b>1</b><l><s>1</s><s>2</s></l></j>")),
    normalize(parseXml("<j><a>shh</a><c>1</c><l><s>1</s><s>3</s></l></j>")),
  );
  assertEquals(d, ["j/a", "j/b: removed", "j/c: added", "j/l/s[2]"]);
});
