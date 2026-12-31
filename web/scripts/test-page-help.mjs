import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const webRoot = dirname(dirname(fileURLToPath(import.meta.url)));
const sourceRoot = join(webRoot, "src");
const tempDir = mkdtempSync(join(webRoot, "node_modules/.noc-ifc-page-help-"));

try {
  writeFileSync(join(tempDir, "package.json"), "{\"type\":\"commonjs\"}");
  // Compile the actual resolver with the installed compiler; Node 18 cannot load TypeScript directly.
  execFileSync(process.execPath, [
    join(webRoot, "node_modules/typescript/bin/tsc"),
    "--ignoreConfig",
    "--target", "ES2020",
    "--module", "commonjs",
    "--moduleResolution", "bundler",
    "--jsx", "react-jsx",
    "--skipLibCheck",
    "--strict",
    "--esModuleInterop",
    "--types", "vite/client",
    "--rootDir", sourceRoot,
    "--outDir", tempDir,
    join(sourceRoot, "utils/pageHelp.ts"),
  ], { cwd: webRoot, stdio: "inherit" });

  const { PAGE_HELP, resolvePageHelp } = require(join(tempDir, "utils/pageHelp.js"));
  const { ACCOUNT_PATH, PAGE_ROUTES } = require(join(tempDir, "utils/routeConfig.js"));
  const { PAGE_TABS } = require(join(tempDir, "utils/pageTabs.js"));

  assertHelpCatalog({ PAGE_HELP, resolvePageHelp, ACCOUNT_PATH, PAGE_ROUTES, PAGE_TABS });
  console.log("Page-help permission and catalog checks passed.");
} finally {
  rmSync(tempDir, { recursive: true, force: true });
}

function assertHelpCatalog({ PAGE_HELP, resolvePageHelp, ACCOUNT_PATH, PAGE_ROUTES, PAGE_TABS }) {
  const permissions = (...ids) => ({ username: "help-test", roles: ["test-role"], permissions: ids });
  const topicIds = help => new Set(help.topics.map(topic => topic.id));

  for (const route of PAGE_ROUTES) {
    assert.ok(PAGE_HELP[route.path], `Missing help for protected route ${route.path}`);
  }
  for (const pathname of [
    ACCOUNT_PATH,
    "/login",
    "/register",
    "/forgot-password",
    "/reset-password",
    "/verify-email",
    "/sso/callback",
    "/ui-kit",
    "/application-error",
  ]) {
    assert.ok(PAGE_HELP[pathname], `Missing help for screen ${pathname}`);
  }

  for (const [pathname, definition] of Object.entries(PAGE_HELP)) {
    const ids = definition.topics.map(topic => topic.id);
    assert.equal(new Set(ids).size, ids.length, `Duplicate topic IDs on ${pathname}`);
    const source = PAGE_TABS[pathname];
    if (!source) continue;
    const knownTabs = new Set(source.tabs.map(tab => tab.id));
    for (const topic of definition.topics) {
      for (const tabId of topic.tabIds ?? (topic.tabId ? [topic.tabId] : [])) {
        assert.ok(knownTabs.has(tabId), `Unknown tab "${tabId}" in ${pathname} help topic "${topic.id}"`);
      }
    }
  }

  const catalog = JSON.parse(readFileSync(new URL("../../contracts/permission_catalog.json", import.meta.url), "utf8"));
  const catalogIds = new Set();
  function collectIds(value) {
    if (Array.isArray(value)) {
      value.forEach(collectIds);
      return;
    }
    if (!value || typeof value !== "object") return;
    if (typeof value.id === "string") catalogIds.add(value.id);
    Object.values(value).forEach(collectIds);
  }
  collectIds(catalog);

  for (const [pathname, definition] of Object.entries(PAGE_HELP)) {
    for (const topic of definition.topics) {
      for (const permission of [...(topic.requires ?? []), ...(topic.requiresAny ?? [])]) {
        assert.ok(catalogIds.has(permission), `Unknown permission "${permission}" in ${pathname} help topic "${topic.id}"`);
      }
    }
  }

  const emailWithoutTemplateAccess = resolvePageHelp("/operational-email", permissions("page.operational-email"));
  for (const topic of ["templates", "signatures", "template-manage"]) {
    assert.ok(!topicIds(emailWithoutTemplateAccess).has(topic), `Template help leaked without access: ${topic}`);
  }

  const roleNameIsNotAccess = resolvePageHelp("/operational-email", {
    username: "help-test",
    roles: ["email.templates.manage"],
    permissions: ["page.operational-email"],
  });
  assert.ok(!topicIds(roleNameIsNotAccess).has("templates"), "A role name was treated as a permission");

  const emailWithTemplateAccess = resolvePageHelp(
    "/operational-email",
    permissions("page.operational-email", "email.templates.manage"),
  );
  for (const topic of ["templates", "signatures", "template-manage"]) {
    assert.ok(topicIds(emailWithTemplateAccess).has(topic), `Template help missing with access: ${topic}`);
  }

  const displayAccount = resolvePageHelp("/account", { ...permissions(), account_type: "display" });
  assert.ok(!topicIds(displayAccount).has("recovery"), "Display account received help for a hidden recovery section");
  const individualAccount = resolvePageHelp("/account", { ...permissions(), account_type: "individual" });
  assert.ok(topicIds(individualAccount).has("recovery"), "Individual account did not receive recovery help");

  const operationalDashboard = resolvePageHelp(
    "/",
    permissions("page.dashboards", "tab.dashboards.operational"),
  );
  assert.ok(topicIds(operationalDashboard).has("operational"));
  assert.ok(!topicIds(operationalDashboard).has("global"));
  assert.ok(!topicIds(operationalDashboard).has("internal"));
  assert.match(operationalDashboard.whatItDoes, /current permissions/);

  const signInHelp = resolvePageHelp("/login", null);
  const signInAccess = signInHelp.topics.find(topic => topic.id === "access");
  assert.match(signInAccess.whatItDoesNot, /permissions/);
  assert.doesNotMatch(signInAccess.whatItDoesNot, /roles/);

  const reportingViewer = resolvePageHelp(
    "/reporting",
    permissions("page.reporting", "tab.reporting.builder"),
  );
  const reportingTopicIds = topicIds(reportingViewer);
  assert.ok(reportingTopicIds.has("builder"));
  for (const id of ["generate", "dispatch", "library-save", "library-delete"]) {
    assert.ok(!reportingTopicIds.has(id), `Reporting action help leaked without access: ${id}`);
  }
  const builderTopic = reportingViewer.topics.find(topic => topic.id === "builder");
  assert.doesNotMatch(builderTopic.whatItDoes, /creates? a report|generates?/i);

  const correlationViewer = resolvePageHelp(
    "/aiops-rca",
    permissions("page.aiops-rca", "tab.aiops-rca.correlation"),
  );
  const correlationTopic = correlationViewer.topics.find(topic => topic.id === "global");
  assert.ok(correlationTopic);
  assert.ok(!topicIds(correlationViewer).has("generate"));
  assert.doesNotMatch(correlationTopic.whatItDoes, /creates? a report/i);

  const resetReviewer = resolvePageHelp(
    "/admin",
    permissions("page.admin", "tab.admin.users", "identity.recovery.review"),
  );
  assert.ok(topicIds(resetReviewer).has("review-password-reset"));
  assert.ok(!topicIds(resetReviewer).has("review-recovery-email"));
  const recoveryEmailReviewer = resolvePageHelp(
    "/admin",
    permissions("page.admin", "tab.admin.users", "identity.recovery-email.approve"),
  );
  assert.ok(topicIds(recoveryEmailReviewer).has("review-recovery-email"));
  assert.ok(!topicIds(recoveryEmailReviewer).has("review-password-reset"));

  const backupViewer = resolvePageHelp(
    "/admin",
    permissions("page.admin", "tab.admin.backup"),
  );
  assert.ok(topicIds(backupViewer).has("backup"));
  assert.ok(!topicIds(backupViewer).has("backup-manage"));
  const backupManager = resolvePageHelp(
    "/admin",
    permissions("page.admin", "tab.admin.backup", "backup.manage"),
  );
  assert.ok(topicIds(backupManager).has("backup-manage"));

  const arcgisViewer = resolvePageHelp(
    "/admin",
    permissions("page.admin", "tab.admin.application"),
  );
  assert.ok(topicIds(arcgisViewer).has("arcgis"));
  assert.ok(!topicIds(arcgisViewer).has("manage-arcgis"));
  const arcgisManager = resolvePageHelp(
    "/admin",
    permissions("page.admin", "tab.admin.application", "settings.application.manage"),
  );
  assert.ok(topicIds(arcgisManager).has("manage-arcgis"));

  assert.equal(ACCOUNT_PATH, "/account");
}
