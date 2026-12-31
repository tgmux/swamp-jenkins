/**
 * A small XML reader and writer for Jenkins config.xml documents: elements,
 * attributes, text, CDATA, comments and character references. Document type
 * declarations are refused, so there are no custom entities to expand.
 *
 * @module
 */

/** An element: attributes in document order, then child elements or text. */
export interface XmlNode {
  name: string;
  attrs: Array<[string, string]>;
  children: XmlNode[];
  /** Concatenated text; only meaningful when there are no child elements. */
  text: string;
}

const ENTITIES: Record<string, string> = {
  lt: "<",
  gt: ">",
  amp: "&",
  quot: '"',
  apos: "'",
};

function decode(s: string): string {
  return s.replace(/&([^;&\s]*);?/g, (m, e: string) => {
    if (m.endsWith(";")) {
      if (Object.hasOwn(ENTITIES, e)) return ENTITIES[e];
      const code = /^#x[0-9a-fA-F]+$/.test(e)
        ? parseInt(e.slice(2), 16)
        : /^#[0-9]+$/.test(e)
        ? parseInt(e.slice(1), 10)
        : NaN;
      if (code > 0 && code <= 0x10ffff) return String.fromCodePoint(code);
    }
    throw new Error(`XML: unknown entity ${m}`);
  });
}

const NAME = /[^\s/>=<"'&]+/y;

/** Parses one XML document. Throws on malformed input. */
export function parseXml(source: string): XmlNode {
  const s = source.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  let i = 0;
  const stack: XmlNode[] = [];
  let root: XmlNode | null = null;
  const fail = (msg: string): never => {
    throw new Error(`XML: ${msg} (at character ${i})`);
  };
  const until = (end: string, from: number): number => {
    const e = s.indexOf(end, from);
    return e < 0 ? fail(`missing ${end}`) : e;
  };
  const addText = (t: string) => {
    if (stack.length) stack[stack.length - 1].text += t;
    else if (t.trim()) fail("text outside the root element");
  };
  const name = (): string => {
    NAME.lastIndex = i;
    const m = NAME.exec(s);
    if (!m) return fail("expected a name");
    i = NAME.lastIndex;
    return m[0];
  };
  const space = () => {
    while (i < s.length && /\s/.test(s[i])) i++;
  };
  while (i < s.length) {
    if (s[i] !== "<") {
      const e = s.indexOf("<", i);
      const end = e < 0 ? s.length : e;
      addText(decode(s.slice(i, end)));
      i = end;
    } else if (s.startsWith("<!--", i)) {
      i = until("-->", i + 4) + 3;
    } else if (s.startsWith("<![CDATA[", i)) {
      const e = until("]]>", i + 9);
      addText(s.slice(i + 9, e));
      i = e + 3;
    } else if (s.startsWith("<?", i)) {
      i = until("?>", i + 2) + 2;
    } else if (s.startsWith("<!", i)) {
      fail("document type declarations are not accepted");
    } else if (s.startsWith("</", i)) {
      i += 2;
      const n = name();
      space();
      if (s[i] !== ">") fail(`malformed </${n}>`);
      i++;
      const open = stack.pop();
      if (open?.name !== n) fail(`</${n}> closes <${open?.name ?? "nothing"}>`);
    } else {
      i++;
      const node: XmlNode = { name: name(), attrs: [], children: [], text: "" };
      for (;;) {
        space();
        if (s[i] === ">" || s.startsWith("/>", i)) break;
        const a = name();
        space();
        if (s[i] !== "=") fail(`attribute ${a} has no value`);
        i++;
        space();
        const q = s[i];
        if (q !== '"' && q !== "'") fail(`attribute ${a} is not quoted`);
        const e = until(q, i + 1);
        node.attrs.push([a, decode(s.slice(i + 1, e))]);
        i = e + 1;
      }
      if (stack.length) stack[stack.length - 1].children.push(node);
      else if (root) fail("more than one root element");
      else root = node;
      if (s[i] === ">") {
        stack.push(node);
        i++;
      } else i += 2;
    }
  }
  if (stack.length) fail(`<${stack[stack.length - 1].name}> is not closed`);
  return root ?? fail("no root element");
}

/** Escapes text for an element or attribute value. */
export function escapeXml(s: string): string {
  // deno-lint-ignore no-control-regex
  const bad = /[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]/.exec(s);
  if (bad) {
    throw new Error(
      `control character U+${
        bad[0].charCodeAt(0).toString(16).padStart(4, "0")
      } cannot be stored in a Jenkins configuration`,
    );
  }
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/\r/g, "&#xd;");
}

/** Builds an element; string content becomes text. */
export function el(
  name: string,
  content: string | number | boolean | XmlNode[] = "",
  attrs: Record<string, string> = {},
): XmlNode {
  return {
    name,
    attrs: Object.entries(attrs),
    children: Array.isArray(content) ? content : [],
    text: Array.isArray(content) ? "" : String(content),
  };
}

/** Writes a document. Text next to child elements (indentation) is dropped. */
export function writeXml(node: XmlNode): string {
  const w = (n: XmlNode): string => {
    const a = n.attrs.map(([k, v]) => ` ${k}="${escapeXml(v)}"`).join("");
    const body = n.children.length
      ? n.children.map(w).join("")
      : escapeXml(n.text);
    return body ? `<${n.name}${a}>${body}</${n.name}>` : `<${n.name}${a}/>`;
  };
  return `<?xml version="1.1" encoding="UTF-8"?>\n${w(node)}\n`;
}

/** The first child element with this name. */
export function child(n: XmlNode, name: string): XmlNode | undefined {
  return n.children.find((c) => c.name === name);
}

const isEmpty = (n: XmlNode) =>
  n.attrs.every(([k]) => k === "plugin") && !n.children.length &&
  n.text.trim() === "";

const uniqueNames = (ns: XmlNode[]) =>
  new Set(ns.map((n) => n.name)).size === ns.length;

/**
 * The document without what Jenkins changes by itself: `plugin` version
 * attributes, indentation, empty elements, and the order of fields (children
 * whose names are all different; lists keep their order).
 */
export function normalize(n: XmlNode): XmlNode {
  const kids = n.children.map(normalize).filter((c) => !isEmpty(c));
  if (uniqueNames(kids)) {
    kids.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
  }
  return {
    name: n.name,
    attrs: n.attrs.filter(([k]) => k !== "plugin")
      .sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0),
    children: kids,
    // Only the children count in an element that has some.
    text: n.children.length ? "" : n.text,
  };
}

/**
 * Where two normalized documents differ, as element paths. Values are left
 * out on purpose: a job configuration can hold secrets.
 */
export function diffPaths(have: XmlNode, want: XmlNode): string[] {
  const out: string[] = [];
  const walk = (a: XmlNode, b: XmlNode, path: string) => {
    if (JSON.stringify(a.attrs) !== JSON.stringify(b.attrs)) {
      out.push(`${path}: attributes`);
    }
    if (a.text !== b.text) out.push(path);
    const both = [...a.children, ...b.children];
    if (uniqueNames(a.children) && uniqueNames(b.children)) {
      for (const n of [...new Set(both.map((c) => c.name))].sort()) {
        const x = child(a, n), y = child(b, n);
        if (x && y) walk(x, y, `${path}/${n}`);
        else out.push(`${path}/${n}: ${x ? "removed" : "added"}`);
      }
    } else if (a.children.length !== b.children.length) {
      out.push(`${path}: ${a.children.length} -> ${b.children.length} entries`);
    } else {
      a.children.forEach((c, i) => {
        const d = b.children[i];
        if (c.name === d.name) walk(c, d, `${path}/${c.name}[${i + 1}]`);
        else out.push(`${path}/${c.name}[${i + 1}]: becomes ${d.name}`);
      });
    }
  };
  walk(have, want, want.name);
  return out;
}
