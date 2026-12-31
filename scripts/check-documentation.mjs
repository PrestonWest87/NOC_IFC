#!/usr/bin/env node

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DOCS = path.join(ROOT, "Documentation");
const GENERATED_DIRS = new Set([
  ".git",
  ".serena",
  "bin",
  "coverage",
  "data",
  "data-dev",
  "dist",
  "node_modules",
  "obj",
]);
const MARKDOWN_EXTENSIONS = new Set([".md", ".markdown"]);
const FRONTEND_EXTENSIONS = new Set([".css", ".js", ".jsx", ".ts", ".tsx"]);
const ROUTE_FOLDER_OWNERS = new Map([
  ["aiops-rca", "pages/AiopsRcaPage.md"],
  ["dashboard", "pages/DashboardPage.md"],
  ["fiber-incidents", "pages/FiberIncidentPage.md"],
  ["keyword-analysis", "pages/KeywordAnalysisPage.md"],
  ["operational-email", "pages/OperationalEmailPage.md"],
  ["regional-grid", "pages/RegionalGridPage.md"],
  ["reporting", "pages/ReportingPage.md"],
  ["resources", "pages/ResourcesPage.md"],
  ["shift-logbook", "pages/ShiftLogbookPage.md"],
  ["threat-telemetry", "pages/ThreatTelemetryPage.md"],
]);
const FRONTEND_FOLDER_OWNERS = new Map([
  ["components/ui", "components/ui/README.md"],
  ["components/widgets", "components/widgets/README.md"],
  ["pages/admin", "pages/admin/README.md"],
]);
const BACKEND_GENERATED_FOLDERS = [
  "NocIfc.Infrastructure/Persistence/EntityFramework/Entities",
  "NocIfc.Infrastructure/Persistence/EntityFramework/Migrations",
];
const SPECIAL_FRONTEND_PAGES = new Map([
  ["utils/AuthProvider.tsx", "utils/AuthContext.md"],
  ["vite-env.d.ts", "vite-env.md"],
]);

const errors = [];
const cache = new Map();
let markdownCount = 0;
let localLinkCount = 0;
let anchorCount = 0;
let backendCount = 0;
let backendNonGeneratedCount = 0;
let backendGeneratedCount = 0;
let backendPageCount = 0;
let frontendCount = 0;
let frontendPageCount = 0;
let groupedFrontendCount = 0;

function listFiles(directory, predicate = () => true) {
  if (!fs.existsSync(directory)) return [];
  const result = [];
  const pending = [directory];

  while (pending.length > 0) {
    const current = pending.pop();
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (!GENERATED_DIRS.has(entry.name)) pending.push(path.join(current, entry.name));
      } else if (entry.isFile()) {
        const absolute = path.join(current, entry.name);
        if (predicate(absolute)) result.push(absolute);
      }
    }
  }

  return result.sort();
}

function relativeToRoot(file) {
  return path.relative(ROOT, file).split(path.sep).join("/");
}

function readText(file) {
  try {
    return fs.readFileSync(file, "utf8");
  } catch {
    return "";
  }
}

function blankNonNewlines(value) {
  return value.replace(/[^\n]/g, " ");
}

function removeFencedCodeAndComments(markdown) {
  const lines = markdown.split("\n");
  let fence = null;
  const visibleLines = lines.map(line => {
    const marker = line.match(/^\s{0,3}(`{3,}|~{3,})/);
    if (fence) {
      if (marker && marker[1][0] === fence.character && marker[1].length >= fence.length) {
        fence = null;
      }
      return blankNonNewlines(line);
    }
    if (marker) {
      fence = { character: marker[1][0], length: marker[1].length };
      return blankNonNewlines(line);
    }
    return line;
  });

  return visibleLines.join("\n").replace(/<!--[\s\S]*?-->/g, blankNonNewlines);
}

function removeInlineCode(markdown) {
  return markdown.replace(/(`+)(?:(?!\1)[\s\S])*?\1/g, blankNonNewlines);
}

function extractInlineLinks(markdown) {
  const links = [];
  let index = 0;

  while (index < markdown.length) {
    const open = markdown.indexOf("[", index);
    if (open < 0) break;
    const image = open > 0 && markdown[open - 1] === "!";
    if (open > 0 && markdown[open - 1] === "\\") {
      index = open + 1;
      continue;
    }

    let labelEnd = open + 1;
    let bracketDepth = 1;
    while (labelEnd < markdown.length && bracketDepth > 0) {
      if (markdown[labelEnd] === "\\") {
        labelEnd += 2;
        continue;
      }
      if (markdown[labelEnd] === "[") bracketDepth += 1;
      if (markdown[labelEnd] === "]") bracketDepth -= 1;
      labelEnd += 1;
    }
    if (bracketDepth !== 0 || markdown[labelEnd] !== "(") {
      index = labelEnd;
      continue;
    }

    let targetStart = labelEnd + 1;
    while (/\s/.test(markdown[targetStart] ?? "")) targetStart += 1;
    let target = "";
    let afterTarget = targetStart;
    if (markdown[targetStart] === "<") {
      const end = markdown.indexOf(">", targetStart + 1);
      if (end < 0) {
        index = targetStart + 1;
        continue;
      }
      target = markdown.slice(targetStart + 1, end);
      afterTarget = end + 1;
    } else {
      let parenDepth = 0;
      while (afterTarget < markdown.length) {
        const character = markdown[afterTarget];
        if (character === "\\" && afterTarget + 1 < markdown.length) {
          target += markdown[afterTarget + 1];
          afterTarget += 2;
          continue;
        }
        if (character === "(") {
          parenDepth += 1;
          target += character;
          afterTarget += 1;
          continue;
        }
        if (character === ")") {
          if (parenDepth === 0) break;
          parenDepth -= 1;
          target += character;
          afterTarget += 1;
          continue;
        }
        if (/\s/.test(character) && parenDepth === 0) break;
        target += character;
        afterTarget += 1;
      }
    }

    if (target) {
      links.push({
        target: target.replace(/&amp;/gi, "&"),
        offset: open,
        image,
      });
    }
    index = afterTarget + 1;
  }

  return links;
}

function decodePath(value, sourceFile, offset) {
  try {
    return decodeURIComponent(value);
  } catch {
    errors.push(`${relativeToRoot(sourceFile)}:${lineAt(readText(sourceFile), offset)}: invalid URL encoding in link path '${value}'`);
    return value;
  }
}

function lineAt(text, offset) {
  return text.slice(0, offset).split("\n").length;
}

function slugHeading(heading) {
  const title = heading
    .replace(/<[^>]*>/g, "")
    .replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")
    .replace(/`+/g, "")
    .replace(/&(?:amp|#38);/gi, "&")
    .trim()
    .toLowerCase();
  return title
    .replace(/[^\p{L}\p{N}_\- ]/gu, "")
    .replace(/ /g, "-");
}

function anchorsFor(file) {
  if (cache.has(file)) return cache.get(file);
  const markdown = removeFencedCodeAndComments(readText(file));
  const anchors = new Set();
  const seen = new Map();

  for (const match of markdown.matchAll(/^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$/gm)) {
    const slug = slugHeading(match[1]);
    if (!slug) continue;
    const occurrence = seen.get(slug) ?? 0;
    seen.set(slug, occurrence + 1);
    anchors.add(occurrence === 0 ? slug : `${slug}-${occurrence}`);
  }

  for (const match of markdown.matchAll(/<[^>]+\b(?:id|name)\s*=\s*["']([^"']+)["'][^>]*>/gi)) {
    anchors.add(match[1]);
  }
  for (const match of markdown.matchAll(/\{#([A-Za-z0-9_-]+)\}/g)) {
    anchors.add(match[1]);
  }

  cache.set(file, anchors);
  return anchors;
}

function checkMarkdownLinks() {
  const markdownFiles = listFiles(ROOT, file => MARKDOWN_EXTENSIONS.has(path.extname(file).toLowerCase()));
  markdownCount = markdownFiles.length;

  for (const file of markdownFiles) {
    const source = removeInlineCode(removeFencedCodeAndComments(readText(file)));
    for (const link of extractInlineLinks(source)) {
      const raw = link.target.trim();
      if (!raw || raw.startsWith("//")) continue;
      if (/^[A-Za-z][A-Za-z0-9+.-]*:/.test(raw)) continue;

      const hashIndex = raw.indexOf("#");
      const beforeHash = hashIndex < 0 ? raw : raw.slice(0, hashIndex);
      const fragment = hashIndex < 0 ? "" : raw.slice(hashIndex + 1).split("?")[0];
      const pathname = beforeHash.split("?")[0];
      const decodedPath = decodePath(pathname, file, link.offset);
      let destination = decodedPath.startsWith("/")
        ? path.resolve(ROOT, `.${decodedPath}`)
        : decodedPath
          ? path.resolve(path.dirname(file), decodedPath)
          : file;

      if (!fs.existsSync(destination)) {
        errors.push(`${relativeToRoot(file)}:${lineAt(source, link.offset)}: missing link target '${raw}'`);
        continue;
      }
      localLinkCount += 1;

      if (!fragment) continue;
      if (fs.statSync(destination).isDirectory()) {
        errors.push(`${relativeToRoot(file)}:${lineAt(source, link.offset)}: fragment '${fragment}' points to a directory`);
        continue;
      }
      if (!MARKDOWN_EXTENSIONS.has(path.extname(destination).toLowerCase())) continue;

      const decodedFragment = decodePath(fragment, file, link.offset);
      anchorCount += 1;
      if (!anchorsFor(destination).has(decodedFragment)) {
        errors.push(`${relativeToRoot(file)}:${lineAt(source, link.offset)}: missing anchor '${decodedFragment}' in '${relativeToRoot(destination)}'`);
      }
    }
  }
}

function checkBackendCoverage() {
  const sourceRoot = path.join(ROOT, "src");
  const referenceRoot = path.join(DOCS, "src");
  const sourceFiles = listFiles(sourceRoot, file => path.extname(file).toLowerCase() === ".cs");
  backendCount = sourceFiles.length;

  const generatedRootPaths = BACKEND_GENERATED_FOLDERS.map(folder => `${folder.split(path.sep).join("/")}/`);
  for (const sourceFile of sourceFiles) {
    const relative = path.relative(sourceRoot, sourceFile).split(path.sep).join("/");
    if (generatedRootPaths.some(folder => relative.startsWith(folder))) {
      backendGeneratedCount += 1;
      continue;
    }
    backendNonGeneratedCount += 1;

    const reference = path.join(referenceRoot, relative.replace(/\.cs$/i, ".md"));
    if (!fs.existsSync(reference)) {
      errors.push(`${relativeToRoot(sourceFile)}: missing source reference '${relativeToRoot(reference)}'`);
      continue;
    }
    backendPageCount += 1;
  }

  for (const folder of BACKEND_GENERATED_FOLDERS) {
    const reference = path.join(referenceRoot, folder, "README.md");
    if (!fs.existsSync(reference)) {
      errors.push(`missing generated-source folder reference '${relativeToRoot(reference)}'`);
    }
  }
}

function checkListedSource(ownerFile, sourceFile) {
  const text = readText(ownerFile);
  const basename = path.basename(sourceFile);
  const escapedBasename = basename.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const listed = new RegExp(`(^|[^A-Za-z0-9_.-])${escapedBasename}(?=$|[^A-Za-z0-9_.-])`, "m").test(text);
  if (!listed) {
    errors.push(`${relativeToRoot(ownerFile)}: does not name grouped source file '${basename}'`);
    return false;
  }
  return true;
}

function checkFrontendCoverage() {
  const sourceRoot = path.join(ROOT, "web", "src");
  const referenceRoot = path.join(DOCS, "web", "src");
  const sourceFiles = listFiles(sourceRoot, file => FRONTEND_EXTENSIONS.has(path.extname(file).toLowerCase())
    || file.endsWith(".d.ts"));
  frontendCount = sourceFiles.length;

  for (const sourceFile of sourceFiles) {
    const relative = path.relative(sourceRoot, sourceFile).split(path.sep).join("/");
    const pieces = relative.split("/");
    let owner = null;

    if (pieces.length > 1 && pieces[0] === "pages" && ROUTE_FOLDER_OWNERS.has(pieces[1])) {
      owner = path.join(referenceRoot, ROUTE_FOLDER_OWNERS.get(pieces[1]));
    } else {
      const groupedPrefix = pieces.slice(0, 2).join("/");
      const groupedOwner = FRONTEND_FOLDER_OWNERS.get(groupedPrefix);
      if (groupedOwner) owner = path.join(referenceRoot, groupedOwner);
    }

    if (owner) {
      groupedFrontendCount += 1;
      if (!fs.existsSync(owner)) {
        errors.push(`${relativeToRoot(sourceFile)}: missing grouped-source owner '${relativeToRoot(owner)}'`);
      } else if (checkListedSource(owner, sourceFile)) {
        frontendPageCount += 1;
      }
      continue;
    }

    const mappedPage = SPECIAL_FRONTEND_PAGES.get(relative);
    const pageRelative = mappedPage ?? relative.replace(/\.d\.ts$/i, ".md").replace(/\.(?:css|js|jsx|ts|tsx)$/i, ".md");
    const reference = path.join(referenceRoot, pageRelative);
    if (!fs.existsSync(reference)) {
      errors.push(`${relativeToRoot(sourceFile)}: missing source reference '${relativeToRoot(reference)}'`);
      continue;
    }
    frontendPageCount += 1;
  }
}

checkMarkdownLinks();
checkBackendCoverage();
checkFrontendCoverage();

if (errors.length > 0) {
  console.error(`Documentation checks failed with ${errors.length} issue${errors.length === 1 ? "" : "s"}:`);
  for (const error of errors) console.error(`- ${error}`);
  console.error("");
  console.error(`Scanned ${markdownCount} Markdown files and ${localLinkCount} local links.`);
  console.error(`Checked ${backendCount} C# files (${backendPageCount}/${backendNonGeneratedCount} direct pages; ${backendGeneratedCount} generated) and ${frontendCount} frontend files.`);
  process.exitCode = 1;
} else {
  console.log("Documentation checks passed.");
  console.log(`Markdown: ${markdownCount} files, ${localLinkCount} local links, ${anchorCount} anchors.`);
  console.log(`C#: ${backendPageCount}/${backendNonGeneratedCount} non-generated files have direct pages; ${backendGeneratedCount} generated files are covered by two folder indexes.`);
  console.log(`Frontend: ${frontendPageCount}/${frontendCount} files have direct or owner-page entries; ${groupedFrontendCount} files are covered by owner pages.`);
}
